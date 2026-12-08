# ADR 0001: inkan Core Library and Frontends

- **Status:** Accepted
- **Date:** 2026-12-08

## Context

Certificate operations rely on fragile `openssl` + `op` + GNU `date` shell steps; `updatectl` also embeds `onepassword-sdk-go`; Quarkus (`services/control-plane`) will later need cert issuance without duplicating 1Password code. The CA hierarchy is set by kahua ADR 0001 (Accepted): one Root CA (20y) signing three `pathlen:0` intermediates — `kahua-tls-ca` (5y), `kahua-mqtt-ca` (10y), `kova-rauc-ca` (10y, `codeSigning` EKU).

## Decision

Build the open-source (Apache-2.0) Go monorepo `inkan` as a `go.work` workspace: a `core` library module plus one module per frontend. `core` owns all issuance logic with `go.step.sm/crypto` and `onepassword-sdk-go`; frontends only parse input, call `core/certs`, and render output. `ctl` (`certctl`, with `kong`) is first; `rest` comes later. `v0.1` only issues leaf certificates from existing CAs. No compatibility with the legacy playbook item layout; `inkan` defines it:

- **CA item** (1Password `Secure Note`, read-only to `inkan`): `chain[file]` = intermediate + root PEM, `key[file]` = encrypted PEM, `password`. One `--issuer op://vault/item` ref names all three.
- **Leaf item** (`Secure Note` titled by name): `chain[file]` = leaf + intermediate PEM, `key[file]` = unencrypted PEM.
- **Trust:** the leaf must verify to the self-signed root at the end of the issuer chain; the vault is the trust boundary.
- **Routing:** one `Store`; `op://` refs go to 1Password, anything else is a local path. CA material is accepted only from `op://` refs, so CA keys never touch disk.
- **Auth:** `OP_SERVICE_ACCOUNT_TOKEN` (automation) or `OP_ACCOUNT` (desktop app with biometric approval, for humans); neither or both set is an error.
- **Lifetimes:** 5y client leaf per ADR 0001; the 825d server default is an `inkan` choice.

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
- The `kahua-ops` CA playbook must re-store CAs in the new layout before first use.
- The `rest` frontend holds an intermediate key online, which kahua ADR 0001 defers, so it needs an ADR 0001 amendment first.
