#!/bin/bash
export PATH="/Users/martin/Library/Python/3.14/bin:/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin"
cd "$(dirname "$0")"
PY=/usr/local/bin/python3
{
  echo "=== ruff ==="
  $PY -m ruff check . 2>&1 | tail -3
  echo "=== mypy ==="
  $PY -m mypy keeper_manifest 2>&1 | tail -3
  echo "=== pytest ==="
  $PY -m pytest -q -p no:cacheprovider 2>&1 | grep -E "FAILED|passed|failed" | tail -8
} > /tmp/km-gates.log 2>&1
echo done > /tmp/km-gates.done
