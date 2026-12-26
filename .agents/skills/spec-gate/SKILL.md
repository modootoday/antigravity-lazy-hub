---
name: spec-gate
description: Validate SpecFold canonical documents, guards, and Draft 2020-12 JSON schemas before opening a PR in antigravity-lazy-hub.
---

# Spec Gate Verification

Run this verification workflow before opening or updating any PR ([[sot:agy-lazy/project-governance]]):

## Steps

1. Sync `spec:count` markers in `README.md` and `SOT_INDEX.md` if documents were added or moved:
   `specfold fix --write`
2. Validate canonical graph, lifecycle rules (`S6`, `X2`), citations (`L1`, `L2`, `L6`), and asset checks (`A1`–`A4`):
   `specfold --no-local check`
3. Run all repository guards (`ai-entry-size`, `ai-doc-size`, `secrets-and-credentials`, `secret-file-patterns`, `local-tier`, `no-utils-dirs`, `evidence-marks`):
   `specfold check --guards`
4. Validate JSON syntax and Draft 2020-12 schemas under `schemas/` using Python `jsonschema`.
5. Confirm `git status` shows no local SpecFold draft-tier files, no secrets, and no legacy/dead files on `v0.x`/`v0.x-rc` ([[sot:agy-lazy/versioning-and-release]]).
