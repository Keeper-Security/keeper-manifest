---
root: false
targets: ["*"]
description: "keeper-manifest coding standards, frameworks, and test coverage rules"
globs: ["**/*"]
---

# Coding standards and frameworks

## Stack

- Python `>=3.11`, tested through 3.14 (see `classifiers` in `pyproject.toml`).
- `uv` workspace with four packages: root `keeper_manifest/` plus
  `src/keeper-manifest-mcp-server/`, `src/keeper-manifest-drift-watch/`,
  `src/keeper-manifest-webui/`.
- Core dependencies: `click` (CLI), `pydantic` v2 (schemas/models),
  `networkx` (dependency graphs), `pyyaml`, `rich` (terminal output),
  `jsonschema`, `keepercommander` (pinned exact version - see below),
  `protobuf`, `pyotp`.
- Don't add a new dependency without checking `task deptry` first - it
  flags unused/undeclared dependencies and is part of CI.

## The `keepercommander` pin

`keepercommander==X.Y.Z` in every `pyproject.toml` is an **exact pin**,
bumped only via `scripts/sync_upstream.py`, on its own schedule - never as a
side effect of a release-branch version bump (`cut_release.sh` explicitly
never touches it) and never by hand-editing the dependency line.

## Linting, formatting, typing

```bash
task check         # ruff check --fix . && ruff format .
task typecheck     # mypy -p keeper_manifest
```

- Ruff config lives in `pyproject.toml` `[tool.ruff.lint]`. The `ignore`
  list suppresses specific codes with a dated comment explaining why (e.g.
  triage batches, stylistic rules not in the project's `select` set,
  security-shaped codes triaged in a SEC review). Don't remove or add to
  `ignore` without the same kind of justification.
- mypy runs in strict-ish mode: `disallow_untyped_defs`,
  `check_untyped_defs`, `strict_equality`. New code should be fully typed;
  `ignore_missing_imports`/`follow_imports = "skip"` overrides exist only
  for specific third-party packages lacking stubs (`yaml`, `azure`,
  `boto3`, `google`, etc.) - don't add a blanket ignore for a first-party
  module.
- Security-shaped lint codes (`S603`, `S607`, `S310`, `S108`, `S105`,
  `S110`, `S112`) are individually triaged and suppressed in
  `[tool.ruff.lint].ignore` with a reason. `bandit` (`[tool.bandit]`) uses a
  `skips` allowlist, not a `tests` allowlist, deliberately - `tests =
  [...]` would silently disable every unlisted check class. Don't invert
  that.

## Test coverage rules

```bash
task test                                   # uv run pytest -q
uv run pytest -q tests/path/to/test_x.py    # one file while iterating
```

- `testpaths = ["src/tests"]`, coverage `fail_under = 81` on the
  `keeper_manifest` package (`[tool.coverage.report]`). A PR that drops
  coverage below that floor needs new tests, not a lowered threshold.
- Pytest markers (`[tool.pytest.ini_options].markers`):
  `integration` (cross-component; live tests are separate, under
  `tests/live/`), `benchmark` (pytest-benchmark baselines), `property`
  (Hypothesis property tests), `slow` (deselect with `-m "not slow"` for a
  fast subset - iteration only, not a landing gate), `lab` (requires live
  Keeper lab credentials, skipped unless `--lab`), `subprocess` (spawns a
  child process).
- **Every behavior change needs a regression test** - this is enforced by
  review convention, not by tooling, so don't skip it because CI didn't
  catch the omission.
- Live tenant tests (`pytest tests/live/`) are opt-in only:
  `KEEPER_MANIFEST_LIVE_TENANT=1` plus the env vars in
  `docs/operations/LIVE_TEST_RUNBOOK.md`. Never run them without
  Keeper-approved credentials for the target tenant.
- `task gates` runs the **full root pytest config**, not just `tests/` -
  this includes the sibling package suites
  (`keeper-manifest-mcp-server`, `keeper-manifest-drift-watch`,
  `keeper-manifest-webui`). A change that only runs the root `tests/`
  directory has not been fully validated.

## Documentation style

Full guide: `docs/STYLE.md`. Key points for anyone (agent or human) editing
docs:

- Second person for instruction, first-person plural only for project-wide
  design statements.
- Name the limit - every capability claim links or inlines its edge case.
- One h1 per page; never skip heading levels.
- `docs/families/*.md` and `docs/integrations/*.md` follow the standard
  templates in `docs/STYLE.md` - don't invent a new shape per file.
- `SCAFFOLD.md` files are author-only design notes, excluded from the
  published mkdocs site (`mkdocs.yml` `exclude_docs:`) - keep them current
  when files move, but don't link to them from public docs.
