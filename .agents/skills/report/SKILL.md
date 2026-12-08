---
name: report
description: Generate a concise final report in .sdlc/reports/<id>.md summarizing intent, budget usage, scenario verification, risk review, and merge status. Use after Review (or on Build halt) before Merge; do not use for editing source code.
---

Write `.sdlc/reports/<id>.md` in clear, simple prose (`writing-style`) from `.sdlc/plans/<id>.md`, deterministic check output, `git diff --stat`, and `.sdlc/review.md` (when present).

1. **Intent & Status:** Record `id`, `type`, goal, and outcome (`ready_for_merge` | `merged` | `halted`).
2. **Budget Usage:** Report actual modified source files and diff lines against `max_source_files` and `max_diff_lines` (noting any `budget_override_reason`).
3. **Scenario Verification:** List every `AC-N` (`test_ref`) and deterministic check result (`pass` | `fail`).
4. **Risk Review:** Summarize `risk_tier`, `risk_escalated`, touched `risk_surfaces`, `[HIGH]`/`[MEDIUM]`/`[LOW]` findings, and human disposition.
