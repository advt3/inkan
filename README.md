# inkan

[![CI](https://github.com/advt3/inkan/actions/workflows/ci.yml/badge.svg?event=pull_request)](https://github.com/advt3/inkan/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/advt3/inkan.svg)](https://pkg.go.dev/github.com/advt3/inkan)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Run a private certificate authority from 1Password, without writing a CA key to disk.

I built inkan for my own edge device platform. Devices, servers and firmware signing all need certificates, and shell scripts around `openssl` and `op` were fragile. A full PKI server was more than the problem needed. inkan is one Go CLI, `certctl`, on top of a reusable library.

```mermaid
flowchart LR
    root["Root CA<br/>20 years"] --> tls["TLS intermediate<br/>5 years"]
    root --> sign["Code-signing intermediate<br/>5 years"]
    tls --> server["Server certificates"]
    tls --> client["Device certificates"]
    sign --> fw["Firmware signing"]
    subgraph vault["1Password: CA keys stay here"]
        root
        tls
        sign
    end
```

## What it does

- Creates root and intermediate CAs, and rotates intermediates into new items.
- Issues server, client and code-signing certificates (EC P-256).
- Exports PEM, PKCS#12 keystores and PKCS#12 truststores.
- Installs the root CA on macOS and Linux.
- Generates random application secrets straight into 1Password.

## Install

```sh
go install github.com/advt3/inkan/ctl/cmd/certctl@latest
```

Or download a binary from [Releases](https://github.com/advt3/inkan/releases).

## Quick start

Log in with the 1Password desktop app, or set `OP_SERVICE_ACCOUNT_TOKEN` instead for automation. Setting both is an error.

```sh
export OP_ACCOUNT="my.1password.com"

# Create a root CA and a TLS intermediate in the "infra" vault
certctl ca init --cn example-root-ca --out op://infra/example-root-ca
certctl ca issue-intermediate \
  --issuer op://infra/example-root-ca \
  --cn example-tls-ca --eku serverAuth --eku clientAuth \
  --out op://infra/example-tls-ca

# Issue a server certificate into ./certs
certctl server issue \
  --issuer op://infra/example-tls-ca \
  --cn api.example.test --san api.example.test --san 10.0.0.5 \
  --out ./certs

# Check it
certctl status --ref ./certs/api.example.test.crt
```

The downloaded Linux binary works only with `OP_SERVICE_ACCOUNT_TOKEN`. It is static so it runs on Intel Atom devices, and the desktop login needs CGO ([ADR 0004](docs/adr/0004-static-linux-release-binary.md)). Use `go install` with a C compiler for the desktop login on Linux.

## Commands

| Command | Purpose |
| --- | --- |
| `ca init` | Create a root CA |
| `ca issue-intermediate` | Create an intermediate CA |
| `ca rotate-intermediate` | Replace an intermediate, keeping the old item |
| `ca install` | Add the root CA to the OS trust store |
| `ca truststore` | Export a CA chain as PKCS#12 |
| `server issue` | Issue a server certificate |
| `client issue` | Issue a client certificate, with an optional CSV audit log |
| `codesign issue` | Issue a code-signing certificate |
| `fetch` | Download a certificate and key as PEM or PKCS#12 |
| `status` | Show subject, SANs and days left; fails if expired |
| `secret generate` | Create random secrets in a 1Password item |

Run `certctl <command> --help` for flags, or read the [man page](docs/man/certctl.1).

## Design decisions

- **CA keys never touch disk.** They are generated and decrypted in memory, and a local path for a CA key is rejected.
- **Create-only in 1Password.** Existing items are never overwritten or deleted, so a mistake can't destroy a CA.
- **Verify before storing.** Each new certificate is checked against its full chain first.
- **The library holds the logic.** The CLI only parses flags, so another frontend can reuse `core`.

inkan has no CRL or OCSP, and anyone who can read the CA item in 1Password can sign certificates. [SECURITY.md](SECURITY.md) lists what it does and does not protect.

More detail: [architecture](docs/architecture.md) and [decision records](docs/adr/).

## Development

Needs Go and [Task](https://taskfile.dev/). `task ci:all` also needs [govulncheck](https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck).

```sh
task check       # gofmt and go vet
task test        # unit tests, no 1Password account needed
task ci:all      # everything CI runs, including coverage and govulncheck
```

## License

[Apache-2.0](LICENSE). Built by [Santiago Hurtado](https://github.com/hurtadosanti).
