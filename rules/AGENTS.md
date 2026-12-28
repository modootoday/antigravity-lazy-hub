# `agy-lazy` Tool & Skill Routing Rule

Use the 3 `agy-lazy` meta-tools for non-pinned skills (`SKILL.md`) and MCP tools:

1. **Discover (`lazy_find`):** Before domain tasks (cloud/DB, UI, mobile, media/Gemini, browser/Cua, Git/Arks, security/testing), call `lazy_find` with concise English keywords. Pass `include_schema: true` to skip `lazy_inspect`; follow `next_cursor` if `truncated: true`.
2. **Inspect (`lazy_inspect`):** Fetch full `input_schema` or `SKILL.md` for `id` when omitted/truncated. Pass `resource` to `lazy_inspect` (or use MCP `resources/read`) for skill companion files (`references/*`, `flows/*`, etc.).
3. **Execute (`lazy_call`):**
   - Single: pass `id` + `arguments`; set `cwd` for workspace stdio tools (`arks`). Use `select` (`[]`), `max_result_chars`, and respect `retryable`.
   - Batch: pass `pipeline` (Lua 5.4 calling `call(id, args)`), mutually exclusive with `id`/`arguments`.
4. **Plugin Sync:** Run `agy-lazy plugin install <target>` to install + absorb. On `SessionStart` drift, never auto-mutate; run `agy-lazy sync --scope global --index` only when asked.

Pinned skills/tools remain direct in context; call natively.
