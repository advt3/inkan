#!/usr/bin/env bash
set -euo pipefail

input=$(cat)
if ! command -v jq >/dev/null 2>&1; then
  echo "BLOCKED: jq is required for block-git-write.sh." >&2
  exit 2
fi
cmd=$(printf '%s' "$input" | jq -r '.tool_input.command // ""')

if printf '%s' "$cmd" | grep -qE '(^|[;&|[:space:]])git([[:space:]]+-[^;&|]+)*[[:space:]]+(commit|push)([[:space:]]|$)' ||
   printf '%s' "$cmd" | grep -qE '(^|[;&|[:space:]])git([[:space:]]+-[^;&|]+)*[[:space:]]+reset[[:space:]]+.*--hard'; then
  echo "BLOCKED: Agents cannot run git commit, git push, or git reset --hard." >&2
  exit 2
fi
