---
id: sot:agy-lazy/documentation-architecture
title: "Documentation Architecture: Human Canon, AI Assets, and Local Tier"
status: active
created: 2026-12-26T19:09:20Z
updated: 2026-12-26T19:38:28Z
owners: [role:project-owner]
tags: [ai-drafted]
verify: [manual]
rel:
  governs: [README.md, SOT_INDEX.md, .spec]
---

# Documentation Architecture: Human Canon, AI Assets, and Local Tier

## Rule

Based on `specfold.build` canonicalization (`specfold 0.7.2` `[확인]`). Parent governance: [[sot:agy-lazy/project-governance]].

### 1. Three-Layer Separation

| Layer | Location | Authority | Rules |
| --- | --- | --- | --- |
| **Canonical Human Tier** | `.spec/` (`sot`, `adr`, `plan`, `research`, `evidence`, `audit`, `guide`, `runbook`, `change`) | Sole Source of Truth | Created/updated via `specfold` CLI; cross-referenced only with `[[id]]` tokens (never raw `.spec/` file paths). |
| **Root Entry Pointers** | `README.md`, `GOVERNANCE.md`, `CONVENTIONS.md`, `SOT_INDEX.md` | Thin navigation layer | Zero duplication of canonical rule text; cite `[[sot:agy-lazy/...]]` and maintain live counts with `<!-- spec:count ... -->` markers (`N1`). |
| **AI Execution Tier** | `AGENTS.md`, `CLAUDE.md`, `.agents/rules/`, `.agents/skills/`, `.agents/agents/` | Derived operational summary | Must not invent new rules; every constraint cites `[[id]]` (`L6`). Size caps: `AGENTS.md <= 12 KiB`, `CLAUDE.md` & rules `<= 6 KiB`, `SKILL.md <= 500` lines (`A1`). |
| **Local Draft Tier** | `.spec.local/` | None (non-canonical) | Git-ignored and blocked by `local-tier` guard (`U1`); never cited by committed docs (`V2`, `L6`). |

### 2. Citation & Evidence Marks

- Cross-document citations inside `.spec/` and `[cites]` paths must use `[[<type>:agy-lazy/<slug-or-stamp>]]` (rules `L1`, `L2`, `L6`).
- Evidence certainty uses strictly the 4 fixed marks defined in [[sot:agy-lazy/conventions]].

## Why

- Separating canonical specs from thin root pointers and AI execution files eliminates drift between documentation, agent prompts, and machine-readable schemas.

## Verification

- `specfold --no-local check` validates `L1`, `L2`, `L6`, `N1`, `V2`, and `A1`–`A4`.
- `specfold check --guards` enforces size caps, `local-tier`, and `evidence-marks`.
