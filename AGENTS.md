# AGENTS.md

Rules and entry points for coding agents working in this repository.

## Commands

- **Install:** `task install` (`go install ./ctl/cmd/certctl`)
- **Test:** `task test` (`go test ./core/... ./ctl/...`)
- **Lint / typecheck:** `task check` (`gofmt -l .` must be empty, `go vet ./core/... ./ctl/... ./internal/...`)
- **Everything CI runs:** `task ci:all` (needs `govulncheck`)

## Rules

- Never run `git commit`, `git push`, or `git reset --hard`. A human commits and merges.
- Never add lint or type suppressions.
- Never review your own diff.
- Fail fast: stop on the first error. No fallbacks, silent recovery, or backward-compatibility paths unless a human asks.
- CA private keys and generated secrets never reach disk, stdout, or argv.
- `certctl` against `op://` refs uses real credentials from the environment. Tests use fakes; unset `OP_SERVICE_ACCOUNT_TOKEN` and `OP_ACCOUNT` before running the binary by hand.

## Pointers

- Architecture: `docs/architecture.md`
- Decisions: `docs/adr/`
- CLI reference: `docs/man/certctl.1`
