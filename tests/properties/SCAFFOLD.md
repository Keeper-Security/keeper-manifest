# SCAFFOLD — `tests/properties/`

## Purpose

Property-based tests using Hypothesis. Generate large input spaces against invariants of the parser and validator. Complements the unit suite by catching parser regressions outside the curated fixture corpus.

## Files

| File | Role |
|---|---|
| `test_manifest_parsing.py` | Property tests for the manifest parser: round-trip stability, schema invariants, error-shape consistency. |

## Where to land new work

| Change | Land here |
|---|---|
| New invariant | new `test_<invariant>.py`; one Hypothesis strategy per invariant. |
| New strategy / generator | inline near the test that uses it; promote to a shared module only when reused. |
| Regression for a Hypothesis-found bug | add the failing example via `@example(...)` so it persists across seeds. |

## Hard rules

| Rule | Status | Evidence |
|---|---|---|
| Tests bounded by Hypothesis defaults from `pyproject.toml` | available | profile defined in `[tool.hypothesis]`. |
| No network, no I/O outside `tmp_path` | available | strategies emit in-memory data. |
| Found counterexamples preserved as `@example` | required | enforced by code review. |

## Sibling pointers

- Parent: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Fuzz coverage doc: [`../../docs/quality/fuzz-coverage.md`](../../docs/quality/fuzz-coverage.md)
- Parser code: [`../../keeper_manifest/core/`](../../keeper_manifest/core/)

## Reasoning notes

Property tests catch issues that the curated corpus misses. Keep strategies tight enough to remain deterministic at the same Hypothesis seed; runaway combinatorics turn this into a perf test.
