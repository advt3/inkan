# ADR 0001: inkan Core Library and Frontends

- **Status:** Accepted
- **Date:** 2026-12-08
- **Amended by:** [ADR 0002](0002-inkan-creates-ca-items.md) (creates CA items), [ADR 0003](0003-inkan-generates-secrets.md) (generates secrets), [ADR 0004](0004-static-linux-release-binary.md) (static Linux binary), [ADR 0005](0005-single-module.md) (one module, one version)

## Context

Certificate operations rely on fragile `openssl` + `op` + GNU `date` shell steps; other tooling also embeds `onepassword-sdk-go`; a future backend service will need cert issuance without duplicating 1Password code. The CA hierarchy is fixed: one Root CA (20y) signing three `pathlen:0` intermediates — a TLS CA (5y), an MQTT CA (10y), and a code-signing CA (10y, `codeSigning` EKU).

## Decision

Build the open-source (Apache-2.0) Go monorepo `inkan` as a `go.work` workspace: a `core` library module plus one module per frontend. `core` owns all issuance logic with `go.step.sm/crypto` and `onepassword-sdk-go`; frontends only parse input, call `core/certs`, and render output. `ctl` (`certctl`, with `kong`) is first; `rest` comes later. `v0.1` only issues leaf certificates from existing CAs. No compatibility with the legacy playbook item layout; `inkan` defines it:

- **CA item** (1Password `Secure Note`, read-only to `inkan`): `chain[file]` = intermediate + root PEM, `key[file]` = encrypted PEM, `password`. One `--issuer op://vault/item` ref names all three.
- **Leaf item** (`Secure Note` titled by name): `chain[file]` = leaf + intermediate PEM, `key[file]` = unencrypted PEM.
- **Trust:** the leaf must verify to the self-signed root at the end of the issuer chain; the vault is the trust boundary.
- **Routing:** one `Store`; `op://` refs go to 1Password, anything else is a local path. CA material is accepted only from `op://` refs, so CA keys never touch disk.
- **Auth:** `OP_SERVICE_ACCOUNT_TOKEN` (automation) or `OP_ACCOUNT` (desktop app with biometric approval, for humans); neither or both set is an error.
- **Lifetimes:** 5y client leaf, matching the hierarchy above; the 825d server default is an `inkan` choice.

## Alternatives Rejected

- JVM `.jar` (no official 1Password Java SDK)
- `cfssl` (stagnant)
- Vault PKI (heavy infra)
- Logic inside the CLI (the REST frontend would duplicate it)
- One module for everything (`kong` or an HTTP framework would leak into the library)
- Separate root ref (one more flag per command; the root is already in the vault)
- CA keys from local files (keys on disk)

## Consequences

- CA keys are decrypted only in memory, never written to disk or argv; `inkan` never writes CA items.
- Desktop-app auth needs CGO, so `certctl` is built natively per platform (no static cross-compile).
- `core` is a public module versioned with `core/vX.Y.Z` tags; until the first tag, `ctl/go.mod` requires `core v0.0.0` resolved by `go.work`, and `go mod tidy` is not run in `ctl/`.
- CAs created by the earlier shell tooling must be re-stored in the new layout before first use.
- The `rest` frontend holds an intermediate key online, which the CA hierarchy decision defers, so it needs an amendment to this ADR first.
