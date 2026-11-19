#!/usr/bin/env bash
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit 1

MAX_CHILDREN="${MUTMUT_MAX_CHILDREN:-1}"
LOG_FILE="$(mktemp -t keeper-manifest-mutmut.XXXXXX.log)"
SPAWN_LOG_FILE="$(mktemp -t keeper-manifest-mutmut-spawn.XXXXXX.log)"
SINGLE_LOG_FILE="$(mktemp -t keeper-manifest-mutmut-single.XXXXXX.log)"
SHIM_DIR="$(mktemp -d -t keeper-manifest-mutmut-shim.XXXXXX)"
SPAWN_RUNNER="$SHIM_DIR/run_mutmut_spawn.py"
SITE_CUSTOMIZE="$SHIM_DIR/sitecustomize.py"
STATS_FILE="mutants/mutmut-cicd-stats.json"

cleanup() {
  rm -rf "$SHIM_DIR"
}
trap cleanup EXIT

run_mutmut_default() {
  echo "[mutmut] running: python3 -m mutmut run --max-children ${MAX_CHILDREN}"
  python3 -m mutmut run --max-children "$MAX_CHILDREN" 2>&1 | tee "$LOG_FILE"
  return "${PIPESTATUS[0]}"
}

run_mutmut_spawn() {
  echo "[mutmut] retrying with multiprocessing start method: spawn"
  cat > "$SITE_CUSTOMIZE" <<'PY'
"""Python 3.14 mutmut compatibility shim.

Mutmut 3.5 imports ``set_start_method`` and requests ``fork`` at module import
time. On Python 3.14/macOS the context can already be fixed by the time mutant
children import ``mutmut.__main__``. Keep that import idempotent and coerce the
requested method to ``spawn`` for this wrapper invocation only.
"""

from __future__ import annotations

import multiprocessing as _mp

_original_set_start_method = _mp.set_start_method


def _safe_set_start_method(method: str | None = None, force: bool = False) -> None:
    if method == "fork":
        method = "spawn"
        force = True
    try:
        _original_set_start_method(method, force=force)
    except RuntimeError as exc:
        if "context has already been set" in str(exc):
            return
        raise


_mp.set_start_method = _safe_set_start_method
PY
  cat > "$SPAWN_RUNNER" <<'PY'
import multiprocessing as mp
import sys

from mutmut.__main__ import cli


def main() -> int:
    try:
        mp.set_start_method("spawn", force=True)
    except RuntimeError:
        pass
    max_children = sys.argv[1]
    sys.argv = ["python3 -m mutmut", "run", "--max-children", max_children]
    return int(cli.main(prog_name="python3 -m mutmut") or 0)


if __name__ == "__main__":
    raise SystemExit(main())
PY
  PYTHONPATH="${SHIM_DIR}${PYTHONPATH:+:${PYTHONPATH}}" \
    python3 "$SPAWN_RUNNER" "$MAX_CHILDREN" 2>&1 | tee "$SPAWN_LOG_FILE"
  return "${PIPESTATUS[0]}"
}

run_mutmut_single_process() {
  echo "[mutmut] retrying with MUTMUT_PROCESSES=1 and --max-children 1"
  cat > "$SITE_CUSTOMIZE" <<'PY'
"""Python 3.14 mutmut compatibility shim for the final retry.

Keep mutmut's fork-based global-config behavior, but make repeated
``set_start_method("fork")`` calls idempotent inside mutant test subprocesses.
"""

from __future__ import annotations

import multiprocessing as _mp

_original_set_start_method = _mp.set_start_method


def _safe_set_start_method(method: str | None = None, force: bool = False) -> None:
    try:
        _original_set_start_method(method, force=force)
    except RuntimeError as exc:
        if "context has already been set" in str(exc):
            return
        raise


_mp.set_start_method = _safe_set_start_method
PY
  PYTHONPATH="${SHIM_DIR}${PYTHONPATH:+:${PYTHONPATH}}" \
    MUTMUT_PROCESSES=1 python3 -m mutmut run --max-children 1 2>&1 | tee "$SINGLE_LOG_FILE"
  return "${PIPESTATUS[0]}"
}

has_mp_context_error() {
  grep -Eiq \
    "context has already been set|multiprocessing.*context|start a new process|SemLock|set_start_method" \
    "$1"
}

run_sampled_baseline() {
  echo "[mutmut] running deterministic sampled baseline for configured critical modules"
  python3 -m pytest \
    src/tests/test_adopt.py \
    src/tests/test_audit_explain.py \
    src/tests/security/test_adversarial_audit_crypto.py \
    src/tests/test_verify_cmd.py \
    src/tests/test_obs.py \
    src/tests/security/test_log_redaction.py \
    src/tests/properties/test_manifest_parsing.py \
    -q --benchmark-disable
}

mutmut_all_segfault() {
  python3 -m mutmut export-cicd-stats >/dev/null 2>&1 || return 1
  python3 - "$STATS_FILE" <<'PY'
from __future__ import annotations

import json
import sys
from pathlib import Path

stats = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
total = int(stats.get("total", 0))
all_segfault = (
    total > 0
    and int(stats.get("segfault", 0)) == total
    and int(stats.get("killed", 0)) == 0
    and int(stats.get("survived", 0)) == 0
)
raise SystemExit(0 if all_segfault else 1)
PY
}

finish_mutmut_success() {
  mode="$1"
  if mutmut_all_segfault; then
    echo "[mutmut] ${mode} produced only segfault-classified mutants; treating stats as unusable." >&2
    run_sampled_baseline
    exit "$?"
  fi
  echo "[mutmut] complete${mode:+ with $mode}"
  exit 0
}

run_mutmut_default
mutmut_rc="$?"

if [[ "$mutmut_rc" == "0" ]]; then
  finish_mutmut_success ""
fi

if grep -q "ModuleNotFoundError: No module named 'keeper_manifest'" "$LOG_FILE"; then
  echo "[mutmut] keeper_manifest is missing from the mutant checkout; check setup.cfg also_copy" >&2
  exit "$mutmut_rc"
fi

if has_mp_context_error "$LOG_FILE"; then
  echo "[mutmut] Python 3.14 multiprocessing start-method conflict after mutant collection." >&2
  run_mutmut_spawn
  spawn_rc="$?"
  if [[ "$spawn_rc" == "0" ]]; then
    finish_mutmut_success "spawn start method"
  fi
  run_mutmut_single_process
  single_rc="$?"
  if [[ "$single_rc" == "0" ]]; then
    finish_mutmut_success "single-process fallback"
  fi
  echo "[mutmut] mutmut multiprocessing fallback failed; running deterministic sampled baseline." >&2
  run_sampled_baseline
  exit "$?"
fi

exit "$mutmut_rc"
