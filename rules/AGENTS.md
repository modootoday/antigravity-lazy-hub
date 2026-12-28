# `agy-lazy` Tool & Skill Routing Rule

Use the 3 unified `agy-lazy` meta-tools for non-pinned skills (`SKILL.md`) and MCP tools:

1. **Discover First (`lazy_find`):** Before answering domain-specific tasks (cloud/Firebase/Cloudflare/GCP, UI/design/Stitch/frontend/React/Next.js, mobile/Android, media/video/image/Gemini API, browser automation/DevTools/Cua, Git/Arks stacked PRs, security/testing/code review) with generic advice or ad-hoc commands, ALWAYS call `lazy_find` first using concise English keywords (even if the user wrote in Korean or another language). Pass `include_schema: true` for one-shot search + stripped schema (skips `lazy_inspect`). Follow `next_cursor` when `truncated` is `true`.
2. **Inspect (`lazy_inspect`):** Fetch the full MCP `input_schema` or `SKILL.md` runbook for an `id` when `include_schema` was omitted or truncated.
3. **Execute (`lazy_call`):**
   - Single call: pass `id` and validated `arguments`; pass the active workspace path in `cwd` when calling workspace-scoped stdio MCP tools (such as `arks` or repo-local tools). Use `select` (dot-paths, `[]`) and `max_result_chars` for compact OutputGuard responses. Respect `retryable` in error envelopes.
   - Multi-tool batch: pass `pipeline` (sandboxed Lua 5.4 script calling `call(id, args)`) without `id`/`arguments` (mutually exclusive).
4. **Plugin Management:** Install and absorb external plugins in one step via `agy-lazy plugin install <target>`. When `SessionStart` reports unabsorbed drift, never auto-mutate; run `agy-lazy sync --scope global --index` only when the user asks to absorb/sync.

Pinned skills and tools remain directly available in context; call them natively without extra meta-tool hops.
