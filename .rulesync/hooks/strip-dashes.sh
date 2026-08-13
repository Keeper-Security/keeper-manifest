#!/usr/bin/env bash
# postToolUse(Write|Edit) hook: replace em dashes (U+2014) and en dashes
# (U+2013) with a plain hyphen-minus in the file the agent just touched.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib-hook-file.sh
source "$SCRIPT_DIR/lib-hook-file.sh"

file="$(hook_edited_file)"
[[ -z "$file" ]] && exit 0
[[ -f "$file" ]] || exit 0

# Binary files (images, etc.) should be left alone.
if command -v file >/dev/null 2>&1; then
  case "$(file -b --mime-type "$file" 2>/dev/null)" in
    text/*|application/json|application/x-yaml|application/toml|inode/x-empty) ;;
    *) exit 0 ;;
  esac
fi

tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT

LC_ALL=C.UTF-8 python3 - "$file" > "$tmp" <<'PY'
import sys

# Unicode escapes, not literal characters: a literal em/en dash here would be
# rewritten to "-" by this very hook the next time this file itself is
# Written/Edited, silently turning the replacement into a no-op.
EM_DASH = "\u2014"
EN_DASH = "\u2013"

path = sys.argv[1]
with open(path, encoding="utf-8") as f:
    text = f.read()

replaced = text.replace(EM_DASH, "-").replace(EN_DASH, "-")
sys.stdout.write(replaced)
PY

if ! cmp -s "$file" "$tmp"; then
  cat "$tmp" > "$file"
fi

exit 0
