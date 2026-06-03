# SCAFFOLD - tests

## Purpose

This folder contains Keeper Manifest's regression suite: mostly offline unit and integration tests, plus opt-in live/perf/property/security subtrees. It protects schema contracts, planner behavior, provider safety, CLI output, and Commander integration boundaries.

## Key files

| File | Role |
|---|---|
| `conftest.py` | Shared fixtures and environment hygiene. |
| `test_cli*.py` | CLI command behavior, dispatch, exit codes, and JSON output. |
| `test_commander_cli*.py` | Mocked Commander provider behavior and live-surface contracts. |
| `test_*_schema.py`, `test_*_models.py` | Schema/model validation for packaged families. |
| `test_*_diff.py`, `test_apply_order_graphs.py` | Diff and graph ordering behavior. |
| `test_cmd_adopt.py`, `test_red_team_run_dir.py` | legacy migration import security and red-team scenarios. |
| `test_cmd_staleness.py`, `test_cmd_orphan_detect.py`, `test_cmd_audit_refs.py`, `test_cmd_rotation_coverage.py`, `test_cmd_env.py` | Secret lifecycle management CLI coverage. |
| `fixtures/` | Snapshot, example, profile, and legacy migration rehearsal fixtures. |
| `live/` | Opt-in tests requiring credentials and live lab access. |
| `perf/`, `properties/`, `security/` | Benchmark, Hypothesis, and adversarial test suites. |

## Subdirectory scaffolds

| Path | Scaffold |
|---|---|
| `tests/_fakes/` | [`_fakes/SCAFFOLD.md`](_fakes/SCAFFOLD.md) |
| `tests/fixtures/` | [`fixtures/SCAFFOLD.md`](fixtures/SCAFFOLD.md) |
| `tests/integration/` | [`integration/SCAFFOLD.md`](integration/SCAFFOLD.md) |
| `tests/live/` | [`live/SCAFFOLD.md`](live/SCAFFOLD.md) |
| `tests/perf/` | [`perf/SCAFFOLD.md`](perf/SCAFFOLD.md) |
| `tests/properties/` | [`properties/SCAFFOLD.md`](properties/SCAFFOLD.md) |
| `tests/security/` | [`security/SCAFFOLD.md`](security/SCAFFOLD.md) |

## Relationships

**Imported by:** pytest, CI, local gate scripts.

**Imports from:** all major Keeper Manifest packages plus fakes under `tests/_fakes/`.

## Entry points for agents

When you change CLI behavior -> start with nearby `test_cli*` coverage.

When you change provider behavior -> start with `test_commander_cli*.py` or family-specific provider tests.

When you change schema/model behavior -> start with `test_*_schema.py` and `test_*_models.py`.

When you need live proof -> read `docs/LIVE_TEST_RUNBOOK.md` before touching `tests/live/`.

## Do NOT touch without review

- Snapshot fixtures - regenerate only with intentional renderer/output changes.
- `tests/live/` - these can mutate lab resources and require cleanup discipline.
- Security/red-team fixtures - expected failures are part of the contract.
- Fake Commander/KSM helpers - accidental realism can make offline tests unsafe.

## Design requirements check

| Requirement | Status | Notes |
|---|---|---|
| Offline default suite | PASS | Live tests are isolated under `tests/live/`. |
| Commander calls mocked in unit tests | PASS | Provider tests should not invoke real `keeper`. |
| Security regression coverage | PASS | Red-team and security folders exist. |
| Fast local feedback | PARTIAL | Suite is broad; run focused tests during edits. |

## Reasoning notes

The suite favors explicit regression pins over clever abstractions because Keeper Manifest's risk is semantic drift. A small source change often needs a focused CLI, core, and provider test together so agents can prove plan/apply/refusal behavior stayed aligned.
