#!/usr/bin/env bash
set -euo pipefail
# Keeper Manifest local gate runner — thin wrapper for Cowork/sandbox sessions.
# (sandbox has Python 3.10; gates require Python 3.14 + installed packages)
#
# Usage: bash .km_gates.sh
# Or via Desktop Commander start_process (non-blocking sentinel pattern):
#
#   Sentinel pattern (non-blocking):
#   osascript -e 'do shell script "cd '\''/Users/martin/Downloads/Cursor tests/keeper-manifest-staging'\'' && rm -f /tmp/km-gates.done && nohup bash .km_gates.sh > /tmp/km-gates.out 2>&1; echo $? > /tmp/km-gates.done &"'
#   # then poll: while [ ! -f /tmp/km-gates.done ]; do sleep 3; done; cat /tmp/km-gates.out

export PATH="${KM_GATES_PYBIN:-$HOME/Library/Python/3.14/bin}:/usr/local/bin:/usr/bin:/bin:$PATH"

REPO_DIR="$(cd "$(dirname "$0")" && pwd)"
exec bash "$REPO_DIR/scripts/local_gates/run_local_gates.sh"
