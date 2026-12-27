# ADR 0002: inkan Creates CA Items

- **Status:** Accepted
- **Date:** 2026-12-08
- **Amends:** [ADR 0001](0001-inkan-core-and-frontends.md)
- **Amended by:** [ADR 0003](0003-inkan-generates-secrets.md) (generates secrets)

## Context

ADR 0001 stated that "`v0.1` only issues leaf certificates from existing CAs" and "`inkan` never writes CA items", leaving Root and Intermediate CA creation to external shell scripts. Replacing those shell steps requires `inkan` itself to initialize Root CAs, issue and rotate `pathlen:0` Intermediate CAs directly in 1Password, and install the Root CA certificate into the OS trust store.

## Decision

Amend ADR 0001 to allow `inkan` (`core/pki`, `core/store`, `core/certs`, and `certctl ca`) to create new CA items in 1Password and install Root certificates into the host trust store:

- **Create-only:** `inkan` may create new Root and Intermediate CA `Secure Note` items (`chain` file, encrypted PKCS#8 `key` file, and a generated 32-byte concealed `password` field), and never overwrites or deletes existing CA items.
- **1Password-only for CA writes:** CA private keys and passwords are generated in memory and written only to `op://` references; local filesystem writes for CA keys remain prohibited.
- **Rotation by new item:** Intermediate CA rotation creates a new 1Password item (`--out`) from an existing intermediate's CN and EKUs (`--from`), leaving the previous item intact.
- **Trust installation:** `certctl ca install` reads only the public `chain` (never the key or password) and installs the Root certificate into the macOS System keychain or Linux CA certificates directory.

## Consequences

- `certctl ca init`, `issue-intermediate`, `rotate-intermediate`, and `install` replace ad-hoc `openssl` + `op` CA provisioning scripts.
- Existing CA items remain immutable from `inkan`; cleanup or archival of retired CAs stays an explicit operator action in 1Password.
