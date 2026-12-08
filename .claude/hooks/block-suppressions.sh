#!/usr/bin/env bash
set -euo pipefail

input=$(cat)
if ! command -v jq >/dev/null 2>&1; then
  echo "BLOCKED: jq is required for block-suppressions.sh." >&2
  exit 2
fi
text=$(printf '%s' "$input" | jq -r '[.tool_input.new_string // "", .tool_input.content // ""] | join("\n")')

if printf '%s' "$text" | grep -qE '(eslint-disable|@ts-ignore|#\s*noqa)'; then
  echo "BLOCKED: Lint/type suppressions (eslint-disable, @ts-ignore, # noqa) are not allowed." >&2
  exit 2
fi
