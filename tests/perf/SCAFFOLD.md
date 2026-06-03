# SCAFFOLD — `tests/perf/`

## Purpose

Performance benchmarks. Captured baselines live in `docs/quality/perf-baseline-*.json`; CI compares fresh runs against the baseline via `.github/workflows/perf_regression.yml`.

## Files

| File | Role |
|---|---|
| `test_pipeline_throughput.py` | Throughput benchmark for the validate → plan → diff → apply (mock) pipeline at canonical manifest sizes. |

## Where to land new work

| Change | Land here |
|---|---|
| New benchmark | `test_<scenario>.py`; use `pytest-benchmark` `benchmark` fixture. |
| New baseline snapshot | `docs/quality/perf-baseline-YYYY-MM-DD.json`; update `perf_regression.yml` reference. |
| New regression threshold | `pyproject.toml` `[tool.pytest_benchmark]` block. |

## Hard rules

| Rule | Status | Evidence |
|---|---|---|
| Benchmarks are deterministic (fixed inputs, no I/O variance) | available | tests use in-memory fixtures. |
| Baseline JSON is committed and dated | available | `docs/quality/perf-baseline-*.json`. |
| Regression workflow is `workflow_dispatch` only | available | `.github/workflows/perf_regression.yml`. |

## Sibling pointers

- Parent: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Quality docs: [`../../docs/quality/SCAFFOLD.md`](../../docs/quality/SCAFFOLD.md)
- Workflow: [`../../.github/workflows/perf_regression.yml`](../../.github/workflows/perf_regression.yml)

## Reasoning notes

Perf tests are intentionally separated from unit tests so the default `pytest` invocation stays fast. Baselines are dated, not overwritten, so historical regressions can be reproduced.
