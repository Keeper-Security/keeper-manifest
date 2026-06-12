#!/usr/bin/env bash
# Canonical pre-commit / CI gate: ruff (lint+format) + mypy + pytest (full root
# config) + capability drift audit + mkdocs strict build.
# Replaces the removed in-tree `scripts/agent/phase0_gates.sh` (see AGENTS.md).
# Safe for CI and local: no live tenant, no network by default.
#
# THIS IS THE ONLY ACCEPTED GATE. Narrow pytest selectors (e.g. -k "not live",
# scoped to tests/ only) are for debugging only — never use them to decide
# whether a change is safe to land. See CONTRIBUTING.md.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"
# Prefer project venv when present.
# shellcheck disable=SC1091
if [[ -f .venv/bin/activate ]]; then
  # shellcheck source=/dev/null
  . .venv/bin/activate
fi
python3 -m ruff check .
python3 -m ruff format --check .
python3 -m mypy keeper_manifest
python3 -m pytest -q
python3 scripts/coverage/capability_audit.py --fail-on-drift
python3 -m mkdocs build --strict --site-dir /tmp/km-mkdocs-gate
