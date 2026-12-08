---
name: architect
description: Document or update system structure using arc42 building blocks (Level 1 context/workflow and Level 2 component decomposition), interfaces, and risks. Use when a feature or high_risk request changes system boundaries, building blocks, or core dependencies; do not use for routine quick changes.
---

Model and verify system boundaries using **arc42** before planning implementation.

1. **Context & Scope:** State what belongs inside the system boundary vs. external actors, repos, or interfaces.
2. **Building Block View:**
   - **Level 1:** Update or confirm the top-level blocks (owners, inputs, outputs, gates) in `docs/architecture.md`.
   - **Level 2:** Decompose affected Level 1 blocks into internal modules, interfaces, and dependencies.
3. **Cross-Cutting & Risks:** Identify touched `risk_surfaces` (auth, schemas, shared core, infra, breaking APIs) and constraints, and link the updated arc42 section from `.sdlc/plans/<id>.md`.
4. If the change also introduces a costly-to-reverse decision, use the `adr` skill separately.
