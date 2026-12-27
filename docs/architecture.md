# Architecture

inkan issues certificates from CAs that live in 1Password. `core` holds all the logic, and frontends only parse input and print results. The reasons behind each choice are in the [decision records](adr/).

## Building blocks

```mermaid
flowchart TD
    main["ctl: certctl"] --> certs["core/certs<br/>workflows"]
    main --> secrets["core/secrets<br/>random secrets"]
    certs --> pki["core/pki<br/>X.509, no storage"]
    certs --> audit["core/audit<br/>CSV log"]
    certs --> store["core/store<br/>Store interface"]
    secrets --> store
    store -->|"CA check"| pki
    store -->|"op://vault/item"| op["1Password SDK"]
    store -->|"anything else"| fs["Local files"]
```

| Package | Owns | Does not do |
| --- | --- | --- |
| `core/pki` | Key generation, signing, chain verification, PKCS#12 | Read or write storage |
| `core/store` | Routing by ref, 1Password item layout, file modes | Sign anything |
| `core/certs` | Load issuer, sign, store, audit, write PKCS#12 files, install the root CA | Parse flags |
| `core/secrets` | Random secret fields | Print values |
| `core/audit` | One CSV row per issued client certificate | Protect the log |
| `ctl/cmd/certctl` | Flags, validation, exit codes | PKI logic |

`core` and `ctl` are packages of one Go module, released together under one `vX.Y.Z` tag ([ADR 0005](adr/0005-single-module.md)).

## Issuing a certificate

```mermaid
sequenceDiagram
    participant U as certctl
    participant C as core/certs
    participant S as core/store
    participant P as core/pki
    U->>C: issuer ref, CN, SANs, output ref
    C->>S: load CA chain, encrypted key, passphrase
    S-->>C: from 1Password only
    C->>P: issue leaf
    Note over P: check issuer validity and expiry<br/>decrypt key in memory<br/>sign, then verify the full chain
    P-->>C: leaf, key, root
    C->>S: store leaf in 1Password or a directory
    C->>C: append audit row (client certificates, if enabled)
    C-->>U: serial, expiry
```

If the audit write fails, the certificate is already stored. The command returns an error that names the serial, so it can be recorded by hand.

## Certificate profile

All keys are EC P-256. Serials are 128-bit random numbers.

| Certificate | Default validity | Constraints |
| --- | --- | --- |
| Root CA | 20 years | Self-signed, signs intermediates only through `certctl` |
| Intermediate CA | 5 years | `pathlen:0`, limited to the EKUs it was created with |
| Server leaf | 825 days | `serverAuth`, at least one SAN |
| Client leaf | 5 years | `clientAuth`, no SANs |
| Code-signing leaf | 825 days | `codeSigning`, no SANs, stored only in 1Password |

A leaf can't outlive its issuer.

## 1Password items

| Item | Contents |
| --- | --- |
| CA | `chain` (PEM), `key` (encrypted PKCS#8), `password` (concealed) |
| Leaf | `chain` (leaf and intermediate), `key` (plain PEM) |
| Secret | Concealed generated fields, plus optional non-secret text fields |

Writes are create-only. Rotating an intermediate creates a new item and leaves the old one in place, so both can be trusted during a rollout.

## Known limits

- No CRL or OCSP.
- The check for an existing 1Password item and the create are two calls. Two runs at the same moment can create two items with the same name.
- `ca install` supports macOS and Linux distributions that use `update-ca-certificates`.
- 1Password access is tested against a fake client. CI does not call the real service.
