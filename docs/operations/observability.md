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
| `keepercmd_import.start` | `import-from-keepercmd` | Run-dir import entry. |
| `keepercmd_import.audit_verified` | `import-from-keepercmd` | Audit-chain verification checkpoint. |
| `keepercmd_import.sha256_verified` | `import-from-keepercmd` | SHA256SUMS verification checkpoint. |
| `keepercmd_import.rows_collected` | `import-from-keepercmd` | Paired/suspect/skipped row counts. |
| `keepercmd_import.complete` | `import-from-keepercmd` | Marker write summary. |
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

## MCP Server

`keeper-manifest-mcp-server` uses its own opt-in environment variable:

```bash
export KEEPER_MANIFEST_MCP_JSON_LOGS=1
export KEEPER_MANIFEST_MCP_CORRELATION_ID="local-dev-001"
keeper-manifest-mcp-server --test-list-tools 2>/tmp/keeper-manifest-mcp-events.jsonl
```

Tool wrappers log `mcp.tool.start`, `mcp.tool.complete`, and `mcp.tool.error` with `tool`, `elapsed_ms`, `status`, and `correlation_id`.

## See also

- [Resource limits audit](../security/resource-limits-audit.md) for the bounded-input controls these logs expose.
- [Routine verification runbook](runbooks/01-routine-verification.md) for day-to-day operator checks.
- [Testing](./testing.md) for validation commands that can run with JSON logs enabled.
