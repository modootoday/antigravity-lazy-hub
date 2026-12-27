---
id: adr:agy-lazy/20261227015809
title: "ADR-006: Hybrid Retrieval (BM25F + TDWA Pure-Rust Dense Vectors + RRF), One-Shot Schema, OutputGuard, and Lua Pipeline Execution"
status: active
created: 2026-12-27T01:58:09Z
updated: 2026-12-27T01:59:23Z
tags: [ai-drafted]
decision_makers: [role:project-owner]
---

# ADR-006: Hybrid Retrieval (BM25F + TDWA Pure-Rust Dense Vectors + RRF), One-Shot Schema, OutputGuard, and Lua Pipeline Execution

## Context

In `v0.1.0-rc.4`, `lazy_find` re-tokenizes the entire catalog per query using single-pass weighted TF without `input_schema` arguments, acronym splitting, typo rescue, Korean/English synonym recall, or dense vector fusion (`[확인]`). Meanwhile, tool execution requires an extra `lazy_inspect` round-trip when schemas are small, large MCP responses can flood the context window without projection/offloading, and multi-step tool orchestration burns full LLM turns per call.

## Options Considered

1. **Option A: Bundle an ONNX/native embedding runtime and keep separate round-trips per tool call.**
   - Breaks zero-native-dep cross-compilation across the 6 release targets (`x86_64/aarch64-linux-gnu`, `x86_64-linux-musl`, `x86_64-pc-windows-msvc`, `aarch64/x86_64-apple-darwin`) and adds heavy binary bloat.
2. **Option B (Selected): Pure-Rust hybrid retrieval (`BM25F` + TDWA 256-dim dense vectors + `RRF`), optional external `embeddings.json` pack, compact one-shot `lazy_find.include_schema`, `OutputGuard`, and sandboxed ephemeral Lua 5.4 `LuaPipelineExecutor`.**
   - Preserves `#![forbid(unsafe_code)]`, zero native dependencies, and `< 400` meta-tool tokens with byte-canonical Prompt Caching prefix stability.

## Decision

Adopt **Option B** as governed by [[sot:agy-lazy/meta-tool-protocol]] and [[sot:agy-lazy/hybrid-pinning-policy]]:

### 1. Pure-Rust Hybrid Retrieval (`BM25F` + TDWA + `RRF`)

- **Pre-indexed `BM25F` (`K1 = 1.2`, `B_f = 0.75`):**
  - Field weights: `name = 3.0` (`name`, `server_name`, `id` suffix), `tags = 2.5`, `summary = 1.5` (`summary`, `description`), `args = 1.0` (bounded recursive walk of `input_schema.properties` keys and nested `title`/`description`).
  - Store `IndexedDoc` (sorted TF lists, lengths, lowercased aliases, sorted `u64` trigrams) and incremental `IndexStats` (excluding `PinTier::Excluded`) on `upsert()` so `search(&self)` stays lock-free and executes in `< 5ms` on 200+ items (`[추정]` ~50–200 µs lexical).
- **Identifier splitter:** Preserve separator and `lower|digit -> UPPER` splits; add acronym boundary splitting (`parseJSONFile` -> `["parse", "json", "file"]`, `getHTTPUrl` -> `["get", "http", "url"]`).
- **Unicode char-trigram typo rescue:** Pack 3-char trigrams into `u64` (`(c0 << 42) | (c1 << 21) | c2`). Fire only on literal query terms (`len >= 3`) with zero exact BM25F hit in that doc, requiring Dice similarity `>= 0.40` (and `>= 2` shared trigrams for `len >= 4`), scoring `1.5 * sim` so non-matches like `"nonexistentxyz"` still yield `total = 0`.
- **Compact KR/EN synonym map:** Static 1-hop table (zero heap allocation); literal tokens weigh `1.0` and synonym expansions weigh `0.65`. Keep `screenshot` and `ui` disjoint to prevent `화면` collision.
- **ScaleMCP TDWA pure-Rust dense vectors:** Contiguous row-major `f32` matrix (`DEFAULT_DIM = 256`, `1.0 KiB`/item), signed Weinberger feature hashing with fixed seed `0x5CA1_E000_0000_0001u64` over whole words and boundary Unicode char n-grams (`3`-grams, `4`-grams for `len >= 4`, `2`-grams for Hangul/CJK), L2-normalized once on `upsert()`, thresholded at `MIN_COSINE = 0.08`.
- **Optional external `embeddings.json` plug-in pack:** Strict fail-closed validation (`version == 1`, file size `<= 64 MiB`, `dimensions` in `32..=4096`, finite floats only, L2-normalize if `normalized == false`). Never compute dot products across different vector spaces; fall back wholesale to built-in TDWA vectors with a warning when invalid or lacking query tokens.
- **Reciprocal Rank Fusion (`RRF`, `k = 60`):** Fuse ranked `BM25F`, TDWA cosine, and trigram lists (`W_BM25 / (60 + r_bm25) + W_SEM / (60 + r_sem) + W_TRI / (60 + r_tri)`), anchored by exact-match tier: `(exact_match_tier desc, rrf_score total_cmp desc, tier_rank asc, id asc)`. Bump `CURSOR_VERSION` from `1` to `2` (zero-legacy).

### 2. Compact 3 Meta-Tools (`< 400` Tokens) & One-Shot Schema

- Combined byte-canonical definition stays at **`1,006 B` / `288` conservative tokens** (`ceil(bytes/3.5)`, `198` punct-split tokens — `112` tokens headroom below `MAX_META_TOOL_TOKENS = 400` `[확인]`).
- All JSON keys serialize in recursive ASCII-sorted byte-canonical order (`description`, `inputSchema`, `name`) to preserve LLM Prompt Caching prefix stability.
- Add `lazy_find.include_schema` (`boolean`, default `false`) and optional `lazyFindResultItem.input_schema` (examples stripped, bounded e.g. `1024` chars) to eliminate an `inspect` round-trip when schemas fit inline.
- Extend `lazy_call` with `max_result_chars` (`256..=65536`), `select` (`string[]`), and `pipeline` (`string`). Drop `required: ["id", "arguments"]` from the wire schema so pipeline-only calls validate cleanly; enforce XOR `(id + arguments)` vs `pipeline` in `schemas/meta-tools.schema.json` and the router dispatcher.

### 3. `OutputGuard` Projection & Offloading

- Stage 1 — Dot-path `select` projection: object keys (`a.b.c`), numeric indices (`items.0.id`), and array wildcards (`items[].id`), capped at `32` selectors and depth `16`.
- Stage 2 — UTF-8-safe `max_result_chars` bound (`256..=65536`, default `16384`).
- Stage 3 — Offload oversized JSON to `<offload_dir>/<unix_ms>-<sanitized_id>-<sha256_8>.json` (`0600` on POSIX, traversal-safe) and return a bounded structural summary envelope while populating optional `truncated`, `offloaded_path`, and `original_chars` fields on `lazyCallOutput`. Fall back to inline truncation if offloading is unavailable or fails.

### 4. Sandboxed Ephemeral Lua 5.4 `LuaPipelineExecutor`

- Reuse `mlua` (`lua54`, `vendored`, `send` — no `async`, no `serialize`) sandbox primitives (`StdLib::TABLE | STRING | MATH | UTF8`, 13 scrubbed globals, `string.dump = nil`, `ChunkMode::Text`) via `tokio::task::spawn_blocking` and `Handle::current().block_on(...)`.
- Instantiate a fresh ephemeral VM per `lazy_call(pipeline=...)` invocation with strict quotas: `max_calls = 16`, `instruction_limit = 100_000`, `memory_limit_bytes = 4_194_304`, `max_value_depth = 16`, cyclic-table rejection, and overall `timeout_ms` wall-clock deadline.
- Inject only the host `call(id, args)` callback and read-only `input`/`args`; enforce `PinTier::Excluded` blocking and forbid recursive `pipeline` execution inside the callback. Map all sandbox/quota errors to `AGY_LAZY_POLICY_SANDBOX_ERROR`.

## Consequences

- Zero new native dependencies and full 6-target cross-compilation compatibility remain intact.
- Search recall improves for camelCase identifiers, tool arguments, typos, and Korean/English queries while staying under `5ms` on 200+ items.
- One-shot schema, `OutputGuard`, and Lua pipelines reduce multi-turn orchestration overhead and protect the context window from oversized MCP payloads.
