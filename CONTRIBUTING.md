# Contributing

Keeper Manifest contributions should be small, reviewable pull requests with tests that show the user-visible behavior being changed.

## Development Setup

```bash
git clone https://github.com/Keeper-Security/keeper-manifest.git
cd keeper-manifest
python3.11 -m venv .venv
. .venv/bin/activate
pip install -e ".[dev]"
```

## Local Checks

**The only accepted pre-commit gate is:**

```bash
bash scripts/local_gates/run_local_gates.sh
```

This runs ruff (lint + format), mypy, the full pytest suite (root config — all
sibling suites), the capability drift audit, and a strict mkdocs build. It must
exit 0 before a change is considered safe to land.

> **Narrow selectors are for debugging only, never for landing.**
> Running `pytest tests/ -k "not live"` or any other ad-hoc selector is fine
> while iterating, but it does not constitute a gate pass — a narrower selector
> hid two regressions on 2026-06-11.

While iterating you can run individual checks:

```bash
python3 -m ruff check .
python3 -m ruff format --check .
python3 -m mypy keeper_manifest
python3 -m pytest -q tests/path/to/specific_test.py
```

- `detect-secrets audit .secrets.baseline` — no unaudited high-confidence findings

Live tenant tests are opt-in. Do not run them unless you have Keeper-approved credentials for the target tenant and have read [`docs/operations/LIVE_TEST_RUNBOOK.md`](./docs/operations/LIVE_TEST_RUNBOOK.md).

## Supported families for community PRs

Keeper Manifest has three tiers of family support. When opening a PR that touches a manifest family:

| Tier | Description | PR scope |
|------|-------------|----------|
| **Live** | Full Commander-backed apply path | Bug fixes, test coverage, behaviour improvements |
| **Partial** | Apply path with field limits | Bug fixes; new fields require Commander API availability |
| **Schema-only** | Validate and mock-plan only | Schema additions require a linked Commander PR or Commander changelog entry confirming the API |

Run `python3 scripts/coverage/capability_audit.py` to see the current tier for each family.

For a **new family PR**: open a Family Coverage Request issue first (see `.github/ISSUE_TEMPLATE/`)
so the team can confirm Commander API readiness before implementation begins.

## Pull Requests

1. Fork the repository or create a branch in the Keeper organization workflow.
2. Make one coherent change with tests and documentation updates when behavior changes.
3. Keep generated files, local credentials, and run artifacts out of the PR.
4. Open the PR against `main` with a concise summary and the exact validation commands you ran.
5. Wait for CI gates to pass before requesting merge.

## Commit Messages

Use Conventional Commits where possible:

```text
feat: add a manifest family
fix: correct ownership marker handling
docs: update the live test runbook
chore: refresh packaging metadata
```

## Security Issues

Do not open public issues for vulnerabilities. Follow [`SECURITY.md`](./SECURITY.md).

## Code of Conduct

Participation is governed by [`CODE_OF_CONDUCT.md`](./CODE_OF_CONDUCT.md).
