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

Run focused tests while iterating, then run the repository gates before opening a PR:

```bash
ruff check .
ruff format --check .
mypy keeper_manifest
pytest -q tests/ -k 'not live'
```

Live tenant tests are opt-in. Do not run them unless you have Keeper-approved credentials for the target tenant and have read [`docs/operations/LIVE_TEST_RUNBOOK.md`](./docs/operations/LIVE_TEST_RUNBOOK.md).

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
