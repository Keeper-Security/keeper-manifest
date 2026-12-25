# Testing Notes

## Coverage and performance tests

Run the full offline suite normally before release or handoff:

```bash
uv run pytest --quiet
```

Run coverage as a separate signal:

```bash
uv run pytest --quiet --cov=keeper_manifest
```

`src/tests/test_perf.py::test_lifecycle_under_budget_500_resources` checks both
wall time and peak RSS for a 500-resource PAM lifecycle. Peak RSS is measured
with `resource.getrusage(...).ru_maxrss`, which is a process-lifetime
high-water mark. Coverage instrumentation and thousands of retained
tests raise that watermark independently of the perf scenario, so RSS is not a
valid budget under coverage or after the process has already crossed the RSS
budget before the perf scenario starts.

The test keeps the wall-time assertion under coverage, but skips the RSS budget
when active coverage tracing is detected. To validate the RSS budget, run the
perf test without coverage:

```bash
uv run pytest src/tests/test_perf.py::test_lifecycle_under_budget_500_resources --quiet
```

## Parser property tests

Parser surfaces that accept legacy migration artifacts and vault YAML have Hypothesis
coverage under `src/tests/properties/`:

```bash
uv run pytest src/tests/properties --quiet
```

These tests generate well-formed `manifest.csv`, SHA256-chained `audit.log`
JSONL, and Pydantic-conformant `keeper-vault.v1` YAML documents. Keep generated
examples small and bounded; the goal is edge discovery, not load testing.

## Integration e2e tests

Synthetic legacy migration run-dir integration tests live under `src/tests/integration/`:

```bash
uv run pytest src/tests/integration --quiet
```

They derive from synthetic run-dir fixtures and create tmp-path variants for tampered audit chains, missing `SHA256SUMS.txt` rows, corrupt record exports, oversized artifacts, and symlinked inputs.

## Throughput benchmarks

The performance benchmark suite lives under `src/tests/perf/`:

```bash
uv run pytest src/tests/perf --benchmark-only
```

Current baselines are intentionally generous: 100-record and 1000-record
legacy migration imports, plus a 10 MiB SHA256SUMS verification path. Treat these as
regression tripwires and compare benchmark history before tightening limits.

## Performance regression gate

`.github/workflows/perf_regression.yml` runs the throughput benchmarks on
`ubuntu-latest` via `workflow_dispatch`. Run it manually before tightening any
performance budget.

The gate restores prior benchmark history from the Actions cache and,
when a baseline is present, fails on mean runtime regressions over 10%:

```bash
pytest src/tests/perf/ \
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

- [Contributing](https://github.com/Keeper-Security/keeper-manifest/blob/main/CONTRIBUTING.md) for the checks that must pass before a pull request.
- [Live test results](../capabilities/LIVE_TEST_RESULTS.md) for the latest live-tenant evidence.
