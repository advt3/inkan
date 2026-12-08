# AGENTS.md

Navigation map for this repository. Keep this file under 100 lines; put stage procedures in `.agents/skills/` and architecture details in `docs/`.

## Commands

- **Install:** `task install` (`go install ./ctl/cmd/certctl`)
- **Test:** `task test` (`go test ./core/... ./ctl/...`)
- **Lint / Typecheck:** `task check` (`gofmt -l .` must be empty, `go vet ./core/... ./ctl/...`)
- **Validate plan:** `sdlctl validate <plan>`
- **Check build:** `sdlctl check <plan>`

## Workflow (`Plan -> Build -> Review -> Merge`)

1. **Plan:** Write `.sdlc/plans/<id>.md` (`type`: `quick` | `feature` | `high_risk`, budgets `max_source_files` / `max_diff_lines`, `open_questions: 0`, Given/When/Then scenarios with `test_ref`). Human approves before Build.
2. **Build:** Single-pass implementation within budget. Halt on any failed deterministic check or budget/risk breach—no self-repair loops.
3. **Review:** Risk-gated (`quick` skips LLM review unless escalated; `feature` and `high_risk` use a read-only `reviewer` != `builder`). Generates `.sdlc/review.md` and final report `.sdlc/reports/<id>.md`.
4. **Merge:** Human-only (`git commit`, `git push`, merge). Inspect `.sdlc/reports/<id>.md`, then clean up `.sdlc/plans/*` and `.sdlc/review.md`.

## Hard Invariants

- Never run `git commit`, `git push`, or `git reset --hard`.
- Never add lint/type suppressions (`eslint-disable`, `@ts-ignore`, `# noqa`).
- Never review your own diff.
- Fail fast: stop on the first error. Never add fallbacks, silent recovery, self-repair loops, or backward-compatibility paths unless the human asks.

## Pointers

- Architecture: `docs/architecture.md`
- Active plans (ephemeral, gitignored): `.sdlc/plans/`
- Review output (ephemeral, gitignored): `.sdlc/review.md`
- Final reports: `.sdlc/reports/`
