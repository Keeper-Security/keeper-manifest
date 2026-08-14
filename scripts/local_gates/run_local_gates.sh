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
uv run ruff check .
uv run ruff format --check .
uv run mypy -p keeper_manifest
uv run pytest -q
uv run python scripts/coverage/capability_audit.py --fail-on-drift
uv run mkdocs build --strict --site-dir /tmp/km-mkdocs-gate
