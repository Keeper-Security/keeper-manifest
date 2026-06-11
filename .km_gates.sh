#!/usr/bin/env bash
# Keeper Manifest gate runner — executes ruff / mypy / pytest on the Mac
# (sandbox has Python 3.10; gates require Python 3.14 + installed packages)
#
# Usage: bash .km_gates.sh
# Or via osascript sentinel pattern (see below).
#
# Sentinel pattern (non-blocking):
#   osascript -e 'do shell script "cd '\''/Users/martin/Downloads/Cursor tests/keeper-manifest-staging'\'' && rm -f /tmp/km-gates.done && nohup bash .km_gates.sh > /tmp/km-gates.out 2>&1; echo $? > /tmp/km-gates.done &"'
#   # then poll: while [ ! -f /tmp/km-gates.done ]; do sleep 3; done; cat /tmp/km-gates.out

set -euo pipefail

export PATH="/Users/martin/Library/Python/3.14/bin:/usr/local/bin:/usr/bin:/bin:$PATH"

REPO_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$REPO_DIR"

OUT="/tmp/km-gates.out"
DONE="/tmp/km-gates.done"
rm -f "$OUT" "$DONE"

run() {
    echo ""
    echo "════════════════════════════════"
    echo "  $*"
    echo "════════════════════════════════"
    "$@"
}

{
    run python3 -m ruff check .
    run python3 -m ruff format --check .
    run python3 -m mypy keeper_manifest
    run python3 -m pytest -q tests/ -k "not live" --tb=short
    echo ""
    echo "ALL GATES GREEN"
} 2>&1 | tee "$OUT"

EXIT=${PIPESTATUS[0]}
echo "$EXIT" > "$DONE"
exit "$EXIT"
