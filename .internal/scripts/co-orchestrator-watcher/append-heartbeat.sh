#!/usr/bin/env bash
set -euo pipefail
# Atomic append to the shared heartbeat log under flock (Linux/glibc-utils) or mkdir dotlock (macOS fallback).
# Usage: append-heartbeat.sh "<line content>" [<log path>]
LOCKFILE="/tmp/co-orch-watcher.lock"
LINE="${1:?usage: append-heartbeat.sh LINE [LOG_PATH]}"
LOG_PATH="${2:-.internal/orchestration/co-orchestrator-watcher.log}"
append_line() {
  printf '%s\n' "$LINE" >> "$LOG_PATH"
  sync
}
if command -v flock >/dev/null 2>&1; then
  (
    flock -n 200 || { echo "LOCK_FAIL: another watcher holds the lock" >&2; exit 2; }
    append_line
  ) 200>"$LOCKFILE"
else
  # macOS lacks flock(1); mkdir is atomic and matches flock -n (single non-blocking attempt).
  _lock="${LOCKFILE}.dir"
  if ! mkdir "$_lock" 2>/dev/null; then
    echo "LOCK_FAIL: another watcher holds the lock" >&2
    exit 2
  fi
  trap 'rmdir "$_lock" 2>/dev/null || true' EXIT
  append_line
fi
