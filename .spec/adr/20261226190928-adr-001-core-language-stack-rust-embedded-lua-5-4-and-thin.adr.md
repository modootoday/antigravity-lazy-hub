---
id: adr:agy-lazy/20261226190928
title: "ADR-001: Core Language Stack (Rust + Embedded Lua 5.4) and Thin Wrapper Strategy"
status: active
created: 2026-12-26T19:09:28Z
updated: 2026-12-26T19:38:31Z
tags: [ai-drafted]
decision_makers: [role:project-owner]
---

# ADR-001: Core Language Stack (Rust + Embedded Lua 5.4) and Thin Wrapper Strategy

## Context

`agy-lazy` sits on the hot path of every Google Antigravity session as a local MCP Stdio multiplexer, skill/tool indexer, and dynamic pinning policy engine. It requires sub-10ms cold start, minimal memory footprint, memory safety across concurrent downstream MCP connections, single-binary distribution via GitHub Releases, and runtime policy customization without recompilation.

## Options Considered

1. **Option A (Selected): Rust Core + Embedded Lua 5.4 (`mlua` sandbox) + Thin Wrappers.**
   - Aligns directly with `modootoday` self-hosted runner toolchains (`rustup`, Cargo cache, `clang` `[확인]`).
   - Strong compile-time guarantees (`#![deny(warnings, dead_code, unused_imports, deprecated)]`) enforce Zero-Legacy rules cleanly.
   - Safe cross-compilation for 6 release targets (Linux gnu/musl/arm64, Windows msvc, macOS arm64/x64).
2. **Option B: C++20 Core + Lua 5.4.**
   - High performance, but higher memory-safety risk, heavier cross-OS build setup, and no preinstalled CMake in the org runner image (`[확인]`).
3. **Option C: Rust Core + C++20 FFI Hybrid.**
   - Unnecessary ABI complexity for v0.x; reserved only if a future OS-native integration requires C++20 via a dedicated ADR.

## Decision

1. Build the core engine in **Rust** (bounded-context Cargo Workspace with `pub(crate)` visibility defaults and `contracts` Shared Kernel) paired with **embedded Lua 5.4** (`mlua` sandboxed runtime) for dynamic pinning/filtering rules.
2. Keep C++20 out of initial scope; if required later, introduce it strictly through a separate ADR with C++20 Modules or Public Header/PIMPL and an `extern "C"` ABI boundary.
3. Provide **Thin Wrappers** only (`wrappers/node/` zero-dependency ESM bootstrapper `@modootoday/agy-lazy`, root native plugin bundle `agy-lazy` at `.antigravity-plugin/`, `mcp_config.json`, `hooks.json`, `rules/`, `scripts/`, `assets/`, and `wrappers/shell/` installers) that verify `SHA256SUMS` against GitHub Releases binaries and forward Stdio/IPC without reimplementing domain logic.

## Consequences

- Fast, single-binary distribution with zero runtime dependencies for end users.
- Strict separation of core engine logic (`crates/`) and policy scripting (`policies/`) with sandboxed instruction/memory limits.
- Enforces conventions in [[sot:agy-lazy/conventions]] and [[sot:agy-lazy/hybrid-pinning-policy]].
