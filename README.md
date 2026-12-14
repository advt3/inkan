# inkan

Go monorepo (`go.work`) for PKI certificate operations backed by 1Password and local files.

## Modules

- `core` (`github.com/advt3/inkan/core`): issuance, PKI verification, 1Password/filesystem stores, and CSV audit logging.
- `ctl` (`github.com/advt3/inkan/ctl`): `certctl` CLI frontend (`ca`, `server issue`, `client issue`, `fetch` with `--format pem|pkcs12`, `status`, `secret generate`).

## Commands

- `task install`: install `certctl` via `go install ./ctl/cmd/certctl`
- `task test`: run `go test ./core/... ./ctl/...`
- `task check`: verify `gofmt -l .` is empty and run `go vet ./core/... ./ctl/...`

## Auth

Set either `OP_SERVICE_ACCOUNT_TOKEN` (automation) or `OP_ACCOUNT` (1Password desktop app with biometric approval) when accessing `op://` references. Setting neither or both fails fast.
