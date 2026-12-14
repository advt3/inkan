---
name: sdlc-build
description: Execute an approved sdlc plan in a single pass with fail-fast deterministic checks. Use when a plan has status approved and open_questions 0; do not use for planning, reviewing, or committing.
---

Implement `.sdlc/plans/<id>.md` in a single pass on a working branch.

1. Run `sdlctl validate --stage build <plan>`. Halt on any non-zero exit. If it warns that sdlc files are older than `sdlctl`, keep going and repeat the warning in your summary; never run `sdlctl init` mid-build.
2. Implement only the bounded file slice and automate every `AC-N` via its `test_ref`.
3. On any divergence from the plan or new risk surface: halt (leave `status: approved`).
4. Run `sdlctl check <plan>` (plan hash, diff budget—fails for `high_risk` above budget + allowance (limit + ceil(limit/5)), warns for other types—suppressions, risk surfaces, `test_ref`s, lint, tests). Halt immediately on any non-zero exit—no retry loops (leave `status: approved`).
5. After all checks pass, set `status: built` and `builder: <your agent name>` in `.sdlc/plans/<id>.md`.
6. Never run `git commit`, `git push`, or `git reset --hard`.
