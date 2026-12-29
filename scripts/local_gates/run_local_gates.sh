#!/usr/bin/env bash
# Canonical pre-commit / CI gate: ruff (lint+format) + mypy + pytest (full root
# config) + capability drift audit + mkdocs strict build.
# Replaces the removed in-tree `scripts/agent/phase0_gates.sh` (see AGENTS.md).
# Safe for CI and local: no live tenant, no network by default.
#
# THIS IS THE ONLY ACCEPTED GATE. Narrow pytest selectors (e.g. -k "not live",
# scoped to tests/ only) are for debugging only - never use them to decide
# whether a change is safe to land. See CONTRIBUTING.md.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"
uv run --all-packages python scripts/security/check_checkout_origin.py --checkout .
uv run --all-packages ruff check .
uv run --all-packages ruff format --check .
uv run --all-packages bandit -q -c pyproject.toml \
  -x src/tests,build,site,htmlcov,scripts/smoke/identity.py,scripts/smoke/scenarios.py \
  -r \
  src/keeper_manifest \
  src/keeper-manifest-mcp-server/keeper_manifest_mcp_server \
  src/keeper-manifest-drift-watch/keeper_manifest_drift_watch \
  integrations \
  scripts
uv run --all-packages pytest -q \
  src/tests/test_checkout_origin_guard.py \
  src/tests/test_boundary_guard.py \
  src/tests/test_core_boundary_gate.py \
  src/tests/security/test_b1_gate_entrypoint.py
python3 scripts/security/execution_surface.py --check
python3 scripts/security/boundary_guard.py --check
python3 scripts/security/core_boundary_gate.py --root . --manifest scripts/security/migrated_modules.json --legacy-policy scripts/security/legacy_non_core_policy.json --print-summary
python3 scripts/security/check_schema_field_dispositions.py --root .
uv run --all-packages python scripts/security/check_routes_and_contracts.py
uv run --all-packages mypy -p keeper_manifest
uv run --all-packages mypy -p keeper_manifest_mcp_server
uv run --all-packages mypy -p keeper_manifest_drift_watch
# MCP deliberately refuses a process that has imported Commander. Keep suites
# isolated so root authentication tests cannot contaminate the MCP process.
if [[ "${KEEPER_MANIFEST_COVERAGE:-0}" == "1" ]]; then
  uv run --all-packages pytest -q src/tests --cov=keeper_manifest --cov-report=term-missing --cov-fail-under=81
else
  uv run --all-packages pytest -q src/tests
fi
uv run --all-packages pytest -q src/keeper-manifest-mcp-server/tests
uv run --all-packages pytest -q src/keeper-manifest-drift-watch/tests
uv run --all-packages python scripts/coverage/capability_audit.py --fail-on-drift
_tmp_mkdocs="$(mktemp -d "${TMPDIR:-/tmp}/km-mkdocs-gate.XXXXXX")"
_tmp_baseline=""
_cleanup_gate_tmp() {
  rm -rf "$_tmp_mkdocs"
  [[ -n "$_tmp_baseline" ]] && rm -f "$_tmp_baseline"
}
trap _cleanup_gate_tmp EXIT
uv run --all-packages mkdocs build --strict --site-dir "$_tmp_mkdocs"
# Run detect-secrets locally against the trusted baseline when available offline
# so secret-scan failures are caught before pushing (CI also runs secret-scan.yml).
_ds_cmd=()
if uv run --all-packages detect-secrets --version >/dev/null 2>&1; then
  _ds_cmd=(uv run --all-packages detect-secrets)
elif command -v uvx >/dev/null 2>&1 && uvx --offline detect-secrets==1.5.0 --version >/dev/null 2>&1; then
  _ds_cmd=(uvx --offline detect-secrets==1.5.0)
fi
if [[ ${#_ds_cmd[@]} -gt 0 ]]; then
  _tmp_baseline="$(mktemp -t km-secrets-baseline.XXXXXX.json)"
  if git rev-parse --verify origin/main >/dev/null 2>&1 && git cat-file -e "origin/main:.secrets.baseline" 2>/dev/null; then
    git show "origin/main:.secrets.baseline" > "$_tmp_baseline"
  elif [[ -f .secrets.baseline ]]; then
    cp .secrets.baseline "$_tmp_baseline"
  else
    echo "detect-secrets baseline not found; skipping local secret scan" >&2
    rm -f "$_tmp_baseline"
    _tmp_baseline=""
  fi
  if [[ -n "$_tmp_baseline" ]]; then
    "${_ds_cmd[@]}" scan --baseline "$_tmp_baseline" \
      --exclude-files '\.git' \
      --exclude-files '\.secrets\.baseline'
    uv run --all-packages python - "$_tmp_baseline" <<'PY'
import json
import sys
from pathlib import Path

data = json.loads(Path(sys.argv[1]).read_text())
flagged = [
    (path, finding["line_number"], finding["type"])
    for path, findings in data.get("results", {}).items()
    for finding in findings
    if finding.get("is_secret") is not False
]
if flagged:
    print(f"Unaudited or confirmed detect-secrets findings: {len(flagged)}")
    for path, line, kind in flagged[:20]:
        print(f"{path}:{line}: {kind}")
    raise SystemExit(1)
PY
    rm -f "$_tmp_baseline"
  fi
fi
