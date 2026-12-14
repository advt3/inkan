---
name: sdlc-review
description: Run adversarial, independent read-only review in plan mode (pre-Build) or diff mode (post-Build). Never edits source code or reviews own work.
---

Verify the target artifact as an independent reviewer (`reviewer != author`) using terse `caveman` style for findings.

## Plan Mode (when `plan_review: required`, pre-Build)
1. Run `sdlctl validate --stage plan-review <plan>` after GATE 1 intent verification. Confirm `plan_reviewer != planner`, `open_questions: 0`, and valid budgets (`max_source_files`, `max_diff_lines`, `budget_override_reason` if overridden; `high_risk` cannot override and its budgets are hard limits, so flag a `high_risk` scope too large for its budget).
2. Verify every `AC-N` has an observable outcome, failure twin, and `test_ref`, and Section 3's bounded slice matches Section 2's arc42 interfaces.
3. Flag hidden `risk_surfaces` (auth, schemas, shared core, infra, breaking APIs) and missing rollback notes. Tag every finding `- [<SEVERITY>][auto_fix|needs_human] <file:line>: <finding>` (`[HIGH]`/`[MEDIUM]`/`[LOW]`), using `[auto_fix]` for mechanical/doc fixes and `[needs_human]` for high-risk or complex choices.
4. Set `plan_reviewer` in `.sdlc/plans/<id>.md`.

## Diff Mode (post-Build)
1. Run `sdlctl validate --stage review --reviewer <your agent name> <plan>` (enforces `reviewer != builder`). Run `sdlctl check <plan>` and confirm it exits `0`; it covers `test_ref` runs, budgets and suppressions.
2. For `quick`: verify deterministic checks and confirm no `risk_surfaces` were touched; skip LLM review unless escalated.
3. For `feature` and `high_risk`: inspect `git diff` against all `AC-N` scenarios, arc42 boundaries, design cohesion (flag sparse/scattered edits across a class or many files as a shotgun-surgery smell), and diff-level risks (blast radius, auth, schemas, infra, breaking APIs).
4. Tag findings `[HIGH]`, `[MEDIUM]`, or `[LOW]` with `file:line` citations and write `.sdlc/review.md` with the JSON verdict (`overall_pass`, `score`, `risk_tier`, `risk_escalated`, `checks`).
5. Review once. After the single fix pass, never review again; remaining findings go to the human.
