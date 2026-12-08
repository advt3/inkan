---
name: adr
description: Draft a lightweight local Architecture Decision Record (ADR) for costly-to-reverse decisions. Use when a feature or high_risk request changes core dependencies, schemas, or boundaries with non-obvious trade-offs; do not use for routine changes or structural arc42 modeling.
---

Capture only decisions that are costly to reverse in a short local ADR before planning.

1. State the context, the decision, and the main trade-off/consequences in ≤ 30 lines.
2. Confirm alignment with `AGENTS.md` and existing arc42 system boundaries.
3. Link the ADR from `.sdlc/plans/<id>.md` so Build and Review can verify adherence.
