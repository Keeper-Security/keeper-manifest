# Testing Notes

This document explains a Keeper Manifest capability, workflow, or maintenance boundary for first-time readers.
## Coverage and performance tests

Run the full offline suite normally before release or handoff:

```bash
python3 -m pytest --quiet
```

Run coverage as a separate signal:

```bash
python3 -m pytest --quiet --cov=keeper_manifest
```

`tests/test_perf.py::test_lifecycle_under_budget_500_resources` checks both
wall time and peak RSS for a 500-resource PAM lifecycle. Peak RSS is measured
with `resource.getrusage(...).ru_maxrss`, which is a process-lifetime
high-water mark. Coverage instrumentation and thousands of previously executed
tests raise that watermark independently of the perf scenario, so RSS is not a
valid budget under coverage or after the process has already crossed the RSS
budget before the perf scenario starts.

The test keeps the wall-time assertion under coverage, but skips the RSS budget
when active coverage tracing is detected. To validate the RSS budget, run the
perf test without coverage:

```bash
python3 -m pytest tests/test_perf.py::test_lifecycle_under_budget_500_resources --quiet
```

## Parser property tests

Parser surfaces that accept keeperCMD artifacts and vault YAML have Hypothesis
coverage under `tests/properties/`:

```bash
python3 -m pytest tests/properties --quiet
```

These tests generate well-formed `manifest.csv`, SHA256-chained `audit.log`
JSONL, and Pydantic-conformant `keeper-vault.v1` YAML documents. Keep generated
examples small and bounded; the goal is edge discovery, not load testing.

## Integration e2e tests

Synthetic keeperCMD run-dir integration tests live under `tests/integration/`:

```bash
python3 -m pytest tests/integration --quiet
```

They derive from synthetic run-dir fixtures and create tmp-path variants for tampered audit chains, missing `SHA256SUMS.txt` rows, corrupt record exports, oversized artifacts, and symlinked inputs.

## Throughput benchmarks

The pytest-benchmark suite lives under `tests/perf/`:

```bash
python3 -m pytest tests/perf --benchmark-only
```

Current baselines are intentionally generous: 100-record and 1000-record
keeperCMD imports, plus a 10 MiB SHA256SUMS verification path. Treat these as
regression tripwires and compare benchmark history before tightening limits.

## Performance regression gate

`.github/workflows/perf_regression.yml` runs the throughput benchmarks on
`ubuntu-latest` via `workflow_dispatch`. Run it manually before tightening any
performance budget.

The gate restores prior pytest-benchmark history from the Actions cache and,
when a baseline is present, fails on mean runtime regressions over 10%:

```bash
pytest tests/perf/ \
  --benchmark-only \
  --benchmark-storage=file://./.benchmarks \
  --benchmark-compare \
  --benchmark-compare-fail=mean:10% \
  --benchmark-autosave \
  --benchmark-json=benchmark-results.json
```

If no baseline has been seeded yet, the workflow runs in seed mode, emits a
warning, saves `.benchmarks`, and uploads `benchmark-results.json` plus the
history JSON as an artifact. Scheduled and `main` runs refresh the cache used by
future PR comparisons.

## See also

- [Coverage gap analysis](../quality/coverage-gap-analysis.md) for current high-value test targets.
- [Fuzz coverage](../quality/fuzz-coverage.md) for property and parser coverage notes.
