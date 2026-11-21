# Observability

Keeper Manifest keeps existing CLI output stable. Structured logs are opt-in and go to stderr.

## Enable JSON logs

```bash
export KEEPER_MANIFEST_JSON_LOGS=1
export KEEPER_MANIFEST_CORRELATION_ID="$(uuidgen | tr '[:upper:]' '[:lower:]')"
keeper-manifest plan keeper-vault.yaml --json >/tmp/plan.json 2>/tmp/keeper-manifest-events.jsonl
```

Each log line is compact JSON with:

- `ts`
- `level`
- `logger`
- `event`
- `message`
- `correlation_id`
- event-specific fields such as `manifest_path`, `provider`, `summary`, `outcomes`, or `failures`

If `KEEPER_MANIFEST_CORRELATION_ID` is absent, Keeper Manifest generates one per process.

## Wired Events

Current event coverage:

| Event | Source | Purpose |
|---|---|---|
| `cli.start` | `keeper_manifest.cli.main` | CLI process/provider start. |
| `cli.validate.start` | `keeper-manifest validate` | Manifest validation entry. |
| `cli.plan.start` / `cli.plan.complete` | `keeper-manifest plan` | Plan lifecycle and summary. |
| `cli.diff.start` / `cli.diff.complete` | `keeper-manifest diff` | Diff lifecycle and exit code. |
| `cli.apply.start` / `cli.apply.complete` | `keeper-manifest apply` | Apply lifecycle, dry-run flag, outcome count. |
| `adopt_import.start` | `adopt` | Run-dir adopt entry. |
| `adopt_import.audit_verified` | `adopt` | Audit-chain verification checkpoint. |
| `adopt_import.sha256_verified` | `adopt` | SHA256SUMS verification checkpoint. |
| `adopt_import.rows_collected` | `adopt` | Paired/suspect/skipped row counts. |
| `adopt_import.complete` | `adopt` | Marker write summary. |
| `audit.explain.start` / `audit.explain.complete` | audit-chain helpers | Audit forensic parsing lifecycle. |
| `audit.verify.complete` / `audit.verify.failure` | audit-chain helpers | Audit verification result. |
| `cli.audit_explain.start` / `cli.audit_explain.complete` | `keeper-manifest audit explain` | User-facing audit command lifecycle. |

## Library API

Use `keeper_manifest._obs.get_logger(__name__)` for module loggers and `keeper_manifest._obs.log_event()` for structured events:

```python
from keeper_manifest._obs import get_logger, log_event

log = get_logger(__name__)
log_event(log, "my.event", resource_type="keeper-vault.v1")
```

`JSONFormatter` is available for embedding Keeper Manifest logs in a larger process.

## Opt-in Bounded Telemetry (`RunTelemetry`)

Slice 3D adds opt-in, finite-cardinality per-run telemetry in `keeper_manifest._obs`:

- **Default-off**: When neither `telemetry_scope(...)` / `RunTelemetry(...)` nor `KEEPER_MANIFEST_TELEMETRY=1` / `KEEPER_MANIFEST_JSON_LOGS=1` is active, telemetry helpers are zero-I/O no-ops (`stdout` and `stderr` are untouched).
- **Stream separation**: `stdout` is strictly reserved for command/JSON output. Structured `telemetry.stage` JSON lines are written to `stderr` **only** when `KEEPER_MANIFEST_JSON_LOGS=1` is enabled (and not inside an explicit `telemetry_scope(enabled=False)` block).
- **Fault isolation**: Internal `record_metric` / `increment_counter` / `phase_span` / context teardown logic swallows internal telemetry exceptions so broken hooks never alter operational return values or mask raised operational errors.

```python
from keeper_manifest._obs import phase_span, record_metric, telemetry_scope

with telemetry_scope(correlation_id="run-001") as tel:
    with phase_span("discover"):
        record_metric("sync_down_executed", 1, stage="sync_down", outcome="ok")
    snap = tel.snapshot()  # deep-copied, redacted dict
```

### Finite Cardinality & Redaction Guarantees

Metric names, stages, and outcomes are strictly bounded to finite `frozenset` allowlists so record UIDs, account IDs, emails, titles, config paths, raw CLI `argv`, and secrets can never become metric keys or labels:

- **Unknown stage or outcome values** passed to `record_stage(...)` or `phase_span(...)` coerce to `"other"`.
- **Unknown counter names** outside `COUNTER_NAMES` are dropped from `RunTelemetry.snapshot()["counters"]`.
- **Redaction**: `correlation_id`, structured event payloads, and snapshots pass through `keeper_manifest.core.redact.redact(...)` and secret-key/pattern scrubbers before returning or serializing to `stderr`.

### Finite Stage & Outcome Labels

- `STAGE_LABELS` (`15`): `discover`, `plan`, `apply`, `validate`, `report`, `role_report`, `bundle`, `transport`, `sync_down`, `enterprise_query`, `pace`, `service_http`, `migrate`, `run`, `other` (recorded with `elapsed_ms` in milliseconds, `ms`).
- `OUTCOME_LABELS` (`11`): `ok`, `error`, `coalesced`, `cache_hit`, `cache_miss`, `paced`, `pace_skipped`, `retried`, `truncated`, `timeout`, `other`.

### Bounded Counter Catalog (`COUNTER_NAMES`)

| Counter | Unit | Seam / Meaning |
|---|---|---|
| `commander_subprocess_calls` | `count` | Commander CLI subprocess invocations (`transport_helpers`, report `runner`). |
| `commander_in_process_calls` | `count` | Bound in-process Commander command executions (`keeper_report_session`, vault/PAM seams). |
| `commander_retries` | `count` | Retry attempts on transient/expired Commander sessions. |
| `sync_down_executed` | `count` | Executed `sync_down` calls during vault/PAM discovery. |
| `sync_down_coalesced` | `count` | Redundant `sync_down` calls coalesced within the same authenticated discovery run. |
| `enterprise_queries_executed` | `count` | Executed `query_enterprise` hydrations. |
| `enterprise_queries_coalesced` | `count` | Reused hydrated `params.enterprise` reads within a bound report session. |
| `cache_hits` | `count` | Per-bundle report memoization or discovery cache hits. |
| `cache_misses` | `count` | Per-bundle report memoization or discovery cache misses. |
| `pace_waits` | `count` | Write-pacing sleep intervals enforced before network-mutating Commander calls. |
| `pace_skipped_local` | `count` | Pacing sleeps skipped for read-only/local validation or dry-run calls. |
| `service_http_requests` | `count` | Commander Service Mode HTTP requests (`POST` submit, `GET` status, `GET` result). |
| `service_http_429_retries` | `count` | Transient HTTP `429` retry attempts inside `CommanderServiceClient`. |
| `service_http_polls` | `count` | Async `/api/v2/status/<id>` poll iterations under the single monotonic deadline. |
| `stdout_bytes` | `bytes` | Captured Commander stdout payload volume. |
| `stderr_bytes` | `bytes` | Captured Commander stderr payload volume. |
| `request_bytes` | `bytes` | Encoded Service Mode HTTP request body bytes. |
| `response_bytes` | `bytes` | Bounded Service Mode HTTP response body bytes (`<= 1 MiB`). |
| `output_truncated_count` | `count` | Subprocess (`5 MiB` / `8 MiB`) or HTTP (`1 MiB`) output ceiling truncations/rejections. |
| `errors_count` | `count` | Operational/transport errors observed across instrumented seams. |

## Performance Regression & Runner Provenance

Synthetic throughput and call-budget benchmarks live in `src/tests/perf/test_pipeline_throughput.py` across `1`, `50`, and `500` record tiers (both cold and warm profiles):

- **Deterministic merge gate (`-p no:benchmark`)**: Enforces algorithmic call-count invariants independent of runner CPU jitter (for example: `discover()` `sync_down_executed <= 1`, `role-report` batched to `2` calls for `<= 200` roles, per-bundle duplicate report memoization, and zero pacing sleeps on read-only local calls).
- **Advisory wall-clock workflow (`.github/workflows/perf_regression.yml`)**: Runs against the exact `.commander-pin` SDK checkout, records `perf-provenance.json` (`baseline_mode` = `seed_uncompared` when no prior `.benchmarks` cache exists vs `compared` when comparing against stored history, plus Python version, runner OS/arch, git SHA, and cold/warm tiers), and treats shared GitHub-hosted runner wall-clock deltas as opt-in regression telemetry rather than a noisy PR merge blocker.

## MCP Server

`keeper-manifest-mcp-server` uses its own opt-in environment variable:

```bash
export KEEPER_MANIFEST_MCP_JSON_LOGS=1
export KEEPER_MANIFEST_MCP_CORRELATION_ID="local-dev-001"
keeper-manifest-mcp-server --test-list-tools 2>/tmp/keeper-manifest-mcp-events.jsonl
```

Tool wrappers log `mcp.tool.start`, `mcp.tool.complete`, and `mcp.tool.error` with `tool`, `elapsed_ms`, `status`, and `correlation_id`.

## See also

- [Resource limits audit](../security/threat-model.md) for the bounded-input controls these logs expose.
- [Routine verification runbook](runbooks/01-routine-verification.md) for day-to-day operator checks.
- [Testing](./testing.md) for validation commands that can run with JSON logs enabled.
