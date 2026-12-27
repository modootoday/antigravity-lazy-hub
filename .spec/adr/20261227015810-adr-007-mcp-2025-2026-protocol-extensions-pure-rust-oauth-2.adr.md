---
id: adr:agy-lazy/20261227015810
title: "ADR-007: MCP 2025/2026 Protocol Extensions, Pure-Rust OAuth 2.1 + PKCE Broker, and Exponential-Decay LFU Optimization Loop"
status: active
created: 2026-12-27T01:58:10Z
updated: 2026-12-27T01:59:24Z
tags: [ai-drafted]
decision_makers: [role:project-owner]
---

# ADR-007: MCP 2025/2026 Protocol Extensions, Pure-Rust OAuth 2.1 + PKCE Broker, and Exponential-Decay LFU Optimization Loop

## Context

`v0.1.0-rc.4` supports static `tools/list` caching (`CACHE_SCHEMA_VERSION = 1`, global `ttl_sec` without scope isolation), drops downstream `notifications/tools/list_changed`, reports `capabilities.tools: {}`, fails without interactive auth when remote MCP endpoints return `401 Unauthorized`, and computes raw cumulative search counts with no temporal decay or session-boundary promotion/demotion planning (`[확인]`).

## Options Considered

1. **Option A: Depend on OpenSSL / `native-tls` / external `oauth2` crates and mutate `pinned` sets live mid-session.**
   - Breaks musl/Windows cross-compilation portability, increases supply-chain surface, and invalidates LLM Prompt Caching prefixes mid-turn.
2. **Option B (Selected): MCP 2025/2026 `listChanged` + `ttlMs`/`cacheScope` (`SchemaCache` v2), pure-Rust OAuth 2.1 + PKCE broker reusing already-locked crates, and session-boundary-only Exponential-Decay LFU `OptimizationPlan`.**
   - Preserves `#![forbid(unsafe_code)]`, zero OpenSSL/`native-tls`, and Prompt Caching stability.

## Decision

Adopt **Option B** as governed by [[sot:agy-lazy/meta-tool-protocol]], [[sot:agy-lazy/hybrid-pinning-policy]], and [[sot:agy-lazy/agy-adapter-contract]]:

### 1. MCP 2025/2026 `listChanged` & `ttlMs`/`cacheScope` (`SchemaCache` v2)

- Advertise `capabilities.tools.listChanged: true` in `initialize` and refactor `serve_loop()` to multiplex inbound `stdin` lines with an outbound notification channel via `tokio::select!`.
- Emit `notifications/tools/list_changed` (no `id`) strictly when the exposed byte-canonical tool-surface hash genuinely changes (downstream `list_changed`, HMR post-swap, or session-boundary `OptimizationPlan` apply) so Prompt Caching prefixes remain intact between real changes.
- Capture optional `ttlMs` (clamped `<= 86_400_000`) and `cacheScope` (`public | private | none | session`) from both page-level and per-tool-level `tools/list` metadata (per-tool overrides page-level).
- Upgrade `SchemaCache` to **`CACHE_SCHEMA_VERSION = 2`** (zero-legacy: v1 entries cleanly miss):
  - Store `cached_at_unix_ms`, `ttl_ms`, and `cache_scope` (`global | workspace:<id> | extra`).
  - Hash filenames as `sha256("{scope}\0{server_name}")` and include `cache_scope` in `config_fingerprint` so workspace overrides never collide with global caches.

### 2. Pure-Rust OAuth 2.1 + PKCE Broker

- **Zero OpenSSL / zero `native-tls` / zero new crate downloads:** Reuse `reqwest` (`rustls-tls`), `sha2`, `base64`, `url`, `getrandom`, `tokio` (explicitly enabling `"net"`), and optionally `zeroize` / `subtle`.
- **Discovery:** On `401 Unauthorized`, parse `WWW-Authenticate: Bearer` (`resource_metadata`, `scope`) and fetch RFC 9728 Protected Resource Metadata, then RFC 8414 Authorization Server Metadata (enforcing exact `issuer` equality, HTTPS-only except loopback `127.0.0.1`/`localhost`/`[::1]`, `S256` support when advertised, optional RFC 7591 DCR). Use `reqwest::redirect::Policy::none()` and explicit timeouts.
- **PKCE (`S256`) & tokens:** 32 CSPRNG bytes -> `BASE64URL_NOPAD` `code_verifier`, SHA-256 `code_challenge`, RFC 8707 `resource` parameter, proactive refresh (`refresh_skew_sec`, default `60`), per-server refresh mutex, refresh-token rotation, and clear-on-`invalid_grant`.
- **Loopback callback (`127.0.0.1:0`):** RFC 8252 §7.3 literal IP, `callback_timeout_sec` (default `120`), `5s` per-connection read timeout, `8 KiB` header cap, ignore non-`/callback` paths, constant-time `state` comparison, and static HTML response (`Cache-Control: no-store`, `Content-Security-Policy: default-src 'none'`, `Connection: close`) without reflecting query values.
- **Owner-only local token store:** `~/.gemini/config/.agy-lazy/auth/<server>.json` (strict `[A-Za-z0-9._-]+` filename guard, atomic temp + `sync_all` + rename). POSIX creates `auth/` with `0700` and token files with `0600` before writing secret bytes. Windows relies on `%USERPROFILE%` NTFS ACL under `#![forbid(unsafe_code)]`. Custom `Debug` prints `[REDACTED]` for secrets; never log tokens, verifiers, or raw auth error bodies.

### 3. Exponential-Decay LFU `OptimizationPlan` Loop

- Compute recency-weighted score using `std` `f64::exp2` (clamping future timestamps to `0.0`):
  - `score(item, now) = sum(weight(e) * 2^(-age_days(e, now) / half_life_days))`
  - Defaults: `half_life_days = 7.0`, event weights `Call { ok: true } = 1.0`, `Call { ok: false } = 0.0`, `Inspect = 0.5`, `Find = 0.25`.
- **Promote** (`Lazy` only, never `Excluded`): when `decayed_score >= promote_score_threshold` (default `3.0`), ordered after demotions so reclaimed `max_pinned_tokens` budget is accounted for.
- **Demote** (`Pinned` only): when `idle_days >= demote_after_idle_days` (default `14.0`; `last_used_at` tracks only `Inspect` and `Call { ok: true }`, ignoring passive `Find`). Skip auto-demotion when telemetry history is empty or shorter than `demote_after_idle_days`, and skip protected items.
- Emit versioned `OptimizationPlan` / `OptimizationRecommendation` (`schemas/optimization-plan.schema.json`, `schema_version: 1`, `apply_timing: const "session_boundary"`).
- **Session-boundary-only rule:** Never mutate live `pinned` sets, projection files, or exposed MCP tool lists mid-session; apply staged plans strictly at session boundaries.

## Consequences

- Remote OAuth 2.1 MCP servers authenticate natively on every target OS without C/FFI TLS dependencies.
- Scoped `SchemaCache` v2 eliminates workspace/global cache collisions and respects downstream freshness hints.
- Exponential-decay LFU prevents stale pinned tools from occupying prompt budget indefinitely while protecting Prompt Caching prefixes mid-session.
