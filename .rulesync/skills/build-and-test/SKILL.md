---
name: build-and-test
description: >-
  Set up the dev environment, run the local quality gates, and iterate on
  keeper-manifest's ruff/mypy/pytest/mkdocs checks. Use whenever installing
  dependencies, running tests, or validating a change before it lands.
targets: ["*"]
---

# Build and test keeper-manifest

This is a `uv` workspace with four packages (`keeper_manifest/` plus the
siblings under `src/`), driven entirely through [Taskfile](https://taskfile.dev/)
tasks. Never invent ad-hoc `pip`/`python -m` invocations when a task exists -
`task --list` is the source of truth.

## First-time setup

```bash
task install
```

Runs `uv sync --all-extras --dev` (installs the root package plus
`keeper-manifest-mcp-server`, `keeper-manifest-drift-watch`, and
`keeper-manifest-webui`, editable) and installs the `prek` git hooks
(lint/format/mypy on commit, Conventional Commit enforcement on the message).

## The only accepted pre-commit / pre-PR gate

```bash
task gates
```

Equivalent to `bash scripts/local_gates/run_local_gates.sh`. Runs, in order:
ruff (lint + format), mypy, the **full root pytest config** (all sibling
suites, not just `tests/`), the capability drift audit
(`scripts/coverage/capability_audit.py`), and a strict `mkdocs build`.

**All four must exit 0 before a change is considered safe to land.** Do not
report a task complete on the strength of a narrower check.

> Narrow selectors (`pytest tests/ -k "not live"`, running only `tests/`
> instead of the root config, etc.) are for debugging only. A narrower
> selector hid two regressions on 2026-06-11. Never use one to decide a
> change is safe to land - always finish with `task gates`.

## Iterating

```bash
task check         # ruff check --fix . && ruff format .
task typecheck     # mypy -p keeper_manifest
task test          # uv run pytest -q
uv run pytest -q tests/path/to/specific_test.py   # one file while iterating
```

- `uv run detect-secrets audit .secrets.baseline` - there must be no
  unaudited high-confidence findings.
- Live tenant tests (`pytest tests/live/`) are skipped by default. Do not
  opt in (`KEEPER_MANIFEST_LIVE_TENANT=1`) without Keeper-approved
  credentials and a read of
  [`docs/operations/LIVE_TEST_RUNBOOK.md`](../../../docs/operations/LIVE_TEST_RUNBOOK.md).

## Regenerating docs and SBOM while iterating

```bash
task docs     # uv run mkdocs build --strict
task sbom     # CycloneDX SBOM -> sbom.json
task deptry   # unused/undeclared dependency sweep (warn-only in CI)
```

## Before opening a PR

1. `task gates` exits 0.
2. At least one regression test added for any behaviour change.
3. `CHANGELOG.md` touched for any user-visible change.
4. The relevant `SCAFFOLD.md` updated when files are added/removed in a
   package.
5. No secrets committed - use `KsmLoginHelper` for anything touching a live
   tenant.
6. Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/)
   (`feat:`, `fix:`, `docs:`, `chore:`) - `task install`'s `prek` hook
   enforces this, and release-please depends on it for versioning and the
   changelog.
