# SCAFFOLD — `docs/quality/`

## Purpose

Quality posture: coverage gaps, dependency hygiene, fuzz coverage, typing posture, and retained performance baselines. Read these to know what is *measured* and what is *intentionally deferred*.

## Files

| File | Role |
|---|---|
| `coverage-gap-analysis.md` | Modules under the project coverage floor and the rationale for each gap. |
| `dependency-hygiene.md` | Pinning policy, sync-with-upstream rules, and pip-audit posture. |
| `fuzz-coverage.md` | Fuzz harness inventory (Hypothesis + targeted), corpora locations, and growth notes. |
| `typing.md` | mypy configuration, strict-mode boundaries, and known-`Any` islands. |
| `perf-baseline-2026-05-10.json` | Snapshot of `tests/perf/` benchmark output, used by `perf_regression.yml`. |

## Where new work lands

| Change | Land here |
|---|---|
| Coverage exception (file under floor) | `coverage-gap-analysis.md`; reference the test gap and the next planned closure. |
| New fuzz target | `fuzz-coverage.md` plus a Hypothesis test under `tests/properties/` (or `tests/security/`). |
| New strict-typing scope | `typing.md`; update `pyproject.toml` `[tool.mypy.overrides]`. |
| Refreshed perf baseline | `perf-baseline-YYYY-MM-DD.json`; update `perf_regression.yml` reference. |

## Sibling pointers

- Parent: [`../reference/SCAFFOLD.md`](../reference/SCAFFOLD.md)
- Tests: [`../../tests/SCAFFOLD.md`](https://github.com/Keeper-Security/keeper-manifest/blob/main/tests/SCAFFOLD.md), [`../../tests/properties/SCAFFOLD.md`](https://github.com/Keeper-Security/keeper-manifest/blob/main/tests/properties/SCAFFOLD.md), [`../../tests/perf/SCAFFOLD.md`](https://github.com/Keeper-Security/keeper-manifest/blob/main/tests/perf/SCAFFOLD.md)
- ADRs: [`../adr/SCAFFOLD.md`](../adr/SCAFFOLD.md)

## Reasoning notes

These docs are deliberately auditable: a reviewer can map every "PARTIAL" or "DEFERRED" claim in the rest of the documentation back to a row here. New deferrals must land here before the related claim ships in user-facing docs.
