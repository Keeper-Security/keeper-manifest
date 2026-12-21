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
uv run --all-packages mkdocs build --strict --site-dir /tmp/km-mkdocs-gate
