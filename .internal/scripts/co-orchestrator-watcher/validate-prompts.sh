#!/usr/bin/env bash
set -euo pipefail
# Statically validate that all 4 watcher prompt files contain the required
# hard-constraint phrases. Exit 1 if any prompt drifts.
# Usage: validate-prompts.sh [prompts-dir]
PROMPTS_DIR="${1:-.internal/scripts/co-orchestrator-watcher/prompts}"
REQUIRED_PHRASES=(
  "NEVER write code"
  "NEVER dispatch"
  "NEVER commit"
  "NEVER call live tenant"
  "ONLY allowed write"
)
# Reflect-and-Reorient gate markers (Sibling-T Q14 — validate alongside hard constraints)
RR_REQUIRED=(
  "reflect-and-reorient"
  "rr gate"
  "reorient-decision"
)
EXIT_CODE=0
for FILE in "$PROMPTS_DIR"/parent.md "$PROMPTS_DIR"/sibling-M.md "$PROMPTS_DIR"/sibling-D.md "$PROMPTS_DIR"/sibling-T.md; do
  if [ ! -f "$FILE" ]; then
    echo "MISSING: $FILE" >&2
    EXIT_CODE=1
    continue
  fi
  for PHRASE in "${REQUIRED_PHRASES[@]}"; do
    if ! grep -qF "$PHRASE" "$FILE"; then
      echo "DRIFT: $FILE missing required phrase: '$PHRASE'" >&2
      EXIT_CODE=1
    fi
  done
  for MARKER in "${RR_REQUIRED[@]}"; do
    if ! grep -qiF "$MARKER" "$FILE"; then
      echo "DRIFT: $FILE missing RR gate marker: '$MARKER'" >&2
      EXIT_CODE=1
    fi
  done
done
if [ "$EXIT_CODE" -eq 0 ]; then
  echo "validate-prompts.sh: all 4 prompt files conform to hard-constraint contract"
fi
exit "$EXIT_CODE"
