---
name: caveman
description: Ultra-terse telegraphic format for non-human, agent-to-agent outputs to minimize token usage. Use for internal plan/diff review notes, machine-consumed review findings, and troubleshooter diagnostics; never use for human-facing plans, docs, or final reports (use writing-style).
---

Compress non-human / agent-to-agent text to minimum tokens while preserving exact facts.

1. **Drop grammar fluff:** Omit articles (`a`, `the`), filler verbs, politeness, and full sentences where fragments suffice.
2. **Keep exact anchors:** Always preserve `AC-N`, `file:line`, symbol names, exit codes, and `[HIGH]`/`[MEDIUM]`/`[LOW]` tags.
3. **Use key-value / arrow shorthand:** e.g. `AC-2 FAIL: auth.go:42 nil err on expired token -> add 401 test`.
4. **Never compress schemas:** Keep required YAML frontmatter and JSON verdict keys exact.
