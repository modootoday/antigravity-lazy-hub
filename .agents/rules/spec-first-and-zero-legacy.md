---
description: Enforce Spec-First Gate 1, git/gh PR workflow, SpecFold guards, and v0.x-rc Zero-Legacy rules.
---

# Spec-First & Zero-Legacy Execution Rule

- **Gate 1 Barrier:** Stop and request human approval before authoring any production code in core crates, source trees, or wrapper layers ([[sot:agy-lazy/project-governance]]).
- **VCS Discipline:** Operate on purpose-named branches (`spec/*`, `docs/*`, `feat/*`, `fix/*`, `chore/*`) via `git` and `gh` CLI only; never push directly to `main` or use `arks` ([[sot:agy-lazy/agent-governance]]).
- **Pre-1.0 Zero-Legacy:** Replace and delete superseded code, schema fields, and tests in the same PR during `v0.x` and `v0.x-rc` ([[sot:agy-lazy/versioning-and-release]]).
- **Anti-Fragmentation:** Never create flat technical-layer directories (`utils`, `helpers`, `common`, or `misc`); cite canonical docs with `[[id]]` only ([[sot:agy-lazy/conventions]]).
- **Local Checks:** Always verify `specfold --no-local check` and `specfold check --guards` pass with 0 errors before PR submission.
