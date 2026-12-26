## Summary

- Summarize what changed and why.
- Cite owning canonical specs/ADRs using `[[sot:agy-lazy/...]]` or `[[adr:agy-lazy/...]]` (never raw `.spec/` file paths).

## Gate & Risk Classification

- **Phase / Gate:** Gate 1 (Spec-First Bootstrap) | Gate 2 (Core/Adapter Implementation) | Gate 3 (GA / Release)
- **Risk Class:** A0 (docs/spec) | A1 (standard code/CI) | A2 (security/governance/breaking/release)
- **Two-person rule target:** No | Yes (`two-person-pending` label)

## Verification

- [ ] `specfold --no-local check` — 0 errors
- [ ] `specfold check --guards` — 0 errors
- [ ] JSON schemas valid (Draft 2020-12) when `schemas/` changed
- [ ] `cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo test` (Phase 2+ when `Cargo.toml` exists)
- Exact commands and numeric outcomes:
  - `<command> -> <result>`

## Zero-Legacy & SemVer Checklist (`v0.x` / `v0.x-rc`)

- [ ] No legacy compatibility shims, `deprecated` aliases, or old schema/config fallbacks retained (SemVer pre-1.0 Zero-Legacy rule)
- [ ] No dead/commented-out old code paths left behind; superseded code/tests replaced in the same PR
- [ ] Breaking changes in `v0.x` or `vX.0.0` documented in `CHANGELOG.md` / `specfold new change`

## Solo-Operator Self-Approval (Temporary)

- [ ] N/A (multi-reviewer PR)
- [ ] Applicable: reason stated below and read-only reviewer report (`spec-reviewer`) attached.
