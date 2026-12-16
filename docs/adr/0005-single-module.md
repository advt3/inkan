# ADR 0005: One Module and One Version

- **Status:** Accepted
- **Date:** 2026-12-16
- **Amends:** [ADR 0001](0001-inkan-core-and-frontends.md)

## Context

ADR 0001 made `core` and `ctl` separate Go modules. Go requires a subdirectory module to be tagged with its path (`core/vX.Y.Z`), so each release needed two tags and a version bump between them. `core` and `ctl` should always have the same version.

## Decision

Use one module, `github.com/advt3/inkan`, at the repository root. One `vX.Y.Z` tag releases the library and `certctl`. Import paths do not change.

## Alternatives Rejected

- Two modules with matching versions: still two tags and a pin to bump for every release.

## Consequences

- `kong` is listed in the module that library users require. It is compiled only into `certctl`.
- Projects that require `github.com/advt3/inkan/core` must require `github.com/advt3/inkan` instead. Requiring both makes the import paths ambiguous.
