---
name: sdlc-plan
description: Create an ephemeral sdlc plan in .sdlc/plans/<id>.md with flow type, budgets, risk surfaces, and Given/When/Then scenarios. Use when starting a change request; do not use for implementing code or reviewing diffs.
---

Create `.sdlc/plans/<id>.md` with YAML frontmatter (`id`, `type`, `status`, `planner`, `plan_reviewer`, `plan_review`, `open_questions`, `max_source_files`, `max_diff_lines`, `budget_override_reason`, `risk_surfaces`, `scenarios[].test_ref`).

0. Run `sdlctl init` (never `--force`) first. It rewrites the managed skills, agents and hooks from `sdlctl` and never overwrites `AGENTS.md`, `settings.json` or `config.yaml`. If it changed files, tell the human to commit them before Build. If it fails on a breaking change, halt: only the human runs `sdlctl init --force`.
1. Select `type` and apply default budgets:
   - `quick`: `max_source_files: 3`, `max_diff_lines: 120` (no `risk_surfaces`, `plan_review: skip`).
   - `feature`: `max_source_files: 8`, `max_diff_lines: 400` (planner sets `plan_review`: `required` | `skip`).
   - `high_risk`: `max_source_files: 12`, `max_diff_lines: 750` (`plan_review: required`).
   `high_risk` budgets are hard limits (`validate` rejects above default, `check` fails above budget + allowance (limit + ceil(limit/5))); a `high_risk` step that will not fit must be split. `quick` and `feature` budgets are design targets: if the change will likely exceed its budget, recommend splitting it into sequential plans the human commits one by one; at Build, `sdlctl check` only warns above budget, and `budget_override_reason` is required if overriding defaults.
   `risk_surfaces` lists surface names from `.sdlc/config.yaml` that the change touches.
2. Write the body for that type, within its line target of non-blank lines; above the target warns. Each section is an exact `## <Section>` heading, once each (see `workflow/01-planning.md`):
   - `quick` (30 lines): Goal, 1–2 Given/When/Then scenarios, Files.
   - `feature` (60 lines): Goal, Out of scope, 3–5 `AC-N` Given/When/Then scenarios with failure twins, How (interfaces, boundaries, `risk_surfaces`), Files.
   - `high_risk` (80 lines): `feature` sections + Rollback.
   First line is the bottom line. Say each fact once; no code, background, or rejected options. Over the allowed maximum means split the change.
3. Ask every open question before writing, so `open_questions: 0` (`writing-style` for prose), and set `status: draft`.
4. Wait for human intent verification (GATE 1) while `status` remains `draft` before plan review runs.
5. When `plan_review: required`, run a single adversarial second-agent plan & risk review (`plan_reviewer != planner`). In the single fix pass, apply only `[auto_fix]` edits, record `[needs_human]` items in `## Open questions` with `open_questions: <N>`, run `sdlctl validate`, and never request a second plan review; wait for human approval (GATE 2).
