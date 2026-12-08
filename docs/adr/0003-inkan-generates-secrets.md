# ADR 0003: inkan Generates Secrets

- **Status:** Accepted
- **Date:** 2026-12-08
- **Amends:** [ADR 0001](0001-inkan-core-and-frontends.md), [ADR 0002](0002-inkan-creates-ca-items.md)

## Context

ADR 0001 scoped `inkan` to TLS certificates only, and ADR 0002 extended it to CA creation in 1Password. Infrastructure playbooks still need to provision random application secrets (such as database passwords and admin tokens) into 1Password without passing secret material through `openssl` pipelines or `op` command-line arguments.

## Decision

Amend ADR 0001 and ADR 0002 to allow `inkan` (`core/secrets`, `core/store`, and `certctl secret generate`) to create generic 1Password items holding generated random secrets:

- **Create-only:** `inkan` may create new `Login` or `Secure Note` items and never overwrites, rotates, or deletes existing items (`--if-missing` skips existing items without modifying them).
- **1Password-only:** Generated secret values come from `crypto/rand` in memory and are written only to `op://vault/item` references; local filesystem output is prohibited.
- **No value exposure:** `certctl secret generate` never prints, exports, or reads back generated secret values. Only `--set` non-secret literal fields appear on argv.

## Consequences

- Widens `inkan`'s boundary from certificates-only to include create-only secret generation in 1Password.
- Playbooks can provision application credentials with `certctl secret generate` without exposing generated secrets in shell pipelines or process arguments.
