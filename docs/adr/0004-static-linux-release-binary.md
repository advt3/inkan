# ADR 0004: Static Linux Release Binary

- **Status:** Accepted
- **Date:** 2026-12-16
- **Amends:** [ADR 0001](0001-inkan-core-and-frontends.md)

## Context

ADR 0001 ruled out static builds because the 1Password desktop-app login needs CGO. The Linux release binary also has to run on Intel Atom devices. A CGO binary depends on the C library of the machine that runs it and can be rejected there with `CPU ISA level is lower than required`.

On Linux, one binary cannot have both: without CGO, the 1Password SDK rejects `OP_ACCOUNT`.

## Decision

| Release binary | CGO | `OP_SERVICE_ACCOUNT_TOKEN` | `OP_ACCOUNT` |
| --- | --- | --- | --- |
| `linux-amd64` | off, `GOAMD64=v1` | yes | no |
| `darwin-arm64` | on | yes | yes |
| `windows-amd64` | off (the SDK does not need it) | yes | yes |

Linux users who want the desktop login build from source with `go install`, which uses CGO when a C compiler is present.

## Alternatives Rejected

- CGO on for Linux: loses the Atom devices, which are the reason to ship a Linux binary.
- Two Linux binaries: one more download to choose from, for a case `go install` already covers.

## Consequences

- Devices and CI use service account tokens; people at a Linux desktop build from source.
- The release workflow only accepts `ctl/vX.Y.Z` tags and builds against the `core` version pinned in `ctl/go.mod`, so `core` is tagged first. `core` and `ctl` share one version number: `ctl/vX.Y.Z` must pin `core vX.Y.Z`, and the workflow fails otherwise.
