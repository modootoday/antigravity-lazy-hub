# `@modootoday/agy-lazy`

Zero-dependency ESM thin bootstrapper for the native `agy-lazy` binary. It resolves the release archive for the current platform, downloads the matching GitHub Releases asset and `SHA256SUMS`, verifies SHA-256 strictly before extraction, caches the binary locally, and spawns it with inherited stdio.

## Usage

```bash
npx @modootoday/agy-lazy serve
```

Or install globally:

```bash
npm install -g @modootoday/agy-lazy
agy-lazy --version
```

## Environment Variables

- `AGY_LAZY_BIN`: Path to a local `agy-lazy` executable (bypasses download and caching; fails closed if missing).
- `AGY_LAZY_LIBC`: On Linux (`x86_64` or `aarch64`), selects `musl` (default) or `gnu`.
- `AGY_LAZY_BASE_URL`: Optional strict `https://` release mirror base URL (credentials, query strings, and fragments rejected).

## Supported Release Targets

- `x86_64-unknown-linux-musl` (default Linux x64)
- `x86_64-unknown-linux-gnu`
- `aarch64-unknown-linux-musl` (default Linux arm64)
- `aarch64-unknown-linux-gnu`
- `aarch64-apple-darwin`
- `x86_64-apple-darwin`
- `x86_64-pc-windows-msvc`
- `aarch64-pc-windows-msvc`

Unsupported platform/architecture combinations fail closed unless `AGY_LAZY_BIN` is set.

## Distribution Policy

`@modootoday/agy-lazy` is retained as an active, CI-tested zero-dependency ESM thin wrapper per `ADR-001`. Primary distribution remains GitHub Releases and `agy plugin install https://github.com/modootoday/antigravity-lazy-hub`; npm publishing via OIDC Trusted Publishing is optional once the package name is registered on npmjs.com.

## Tests

```bash
npm test
```
