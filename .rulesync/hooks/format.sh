#!/usr/bin/env bash
# postToolUse(Write|Edit) hook: auto-format the file the agent just touched.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib-hook-file.sh
source "$SCRIPT_DIR/lib-hook-file.sh"

file="$(hook_edited_file)"
[[ -z "$file" ]] && exit 0
[[ -f "$file" ]] || exit 0

case "$file" in
  *.py)
    if command -v uv >/dev/null 2>&1; then
      uv run ruff format --quiet "$file" 2>/dev/null || true
      uv run ruff check --quiet --fix "$file" 2>/dev/null || true
    fi
    ;;
esac

exit 0
