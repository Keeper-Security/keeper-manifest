# I3 Audit-Chain Extension Protocol

This document explains a Keeper Manifest capability, workflow, or maintenance boundary for first-time readers.
## Scope

`keeper_tenant_migrate` v1.7.6 extended the Keeper Manifest hook integration with five
additional audit verbs:

- `cleanup`
- `transfer-user`
- `take-ownership-restore`
- `point-of-no-return`
- `undo`

The first four verbs are appended to the normal run-dir `audit.log`. The
`undo` verb is different: it is written to `audit.undo.log`, a separate
sidecar chain in the same run directory. Consumers that need the complete
post-migration history must read both files.

Runs produced before `keeper_tenant_migrate` v1.7.6 can still have a valid
`audit.log`, but the chain is incomplete for I3 purposes because these five
events were not emitted. Treat a pre-1.7.6 run as "legacy coverage" rather than
as proof that no cleanup, ownership restore, point-of-no-return, transfer, or
undo activity occurred.

## Chain Format

Both `audit.log` and `audit.undo.log` are newline-delimited JSON. Each
non-blank line is an event object with:

- `prev_hash`: link to the previous event in the same file.
- `signature`: SHA256 digest of the canonical event payload with `signature`
  omitted.
- `timestamp` or equivalent time field when emitted by the producer.
- An operation field such as `event`, `operation`, `subcommand`, `command`,
  `type`, or `action`.

Keeper Manifest verification accepts the current keeperCMD convention where `prev_hash`
links to the previous event signature, and the older fixture convention where
`prev_hash` links to the previous raw line hash. Genesis rows may use an empty
string or a 64-character zero hash. Consumers should verify the shape present
in the file and must not rewrite a valid chain into the other shape.

`audit.undo.log` is not a continuation of `audit.log`. It is a second chain.
The complete I3 audit history is the verified main chain plus the verified undo
chain, with source file and line number preserved for every event.

## v1.7.6 Verb Semantics

| Verb | File | Semantics |
|------|------|-----------|
| `cleanup` | `audit.log` | Records cleanup activity that removes or reconciles migration leftovers. Treat it as evidence for destructive or state-converging cleanup work. |
| `transfer-user` | `audit.log` | Records a user-transfer operation and its submitted inputs/outcome. Use it to correlate account custody changes during migration or cleanup. |
| `take-ownership-restore` | `audit.log` | Records restoration after a take-ownership workflow. Consumers should treat it as evidence that a temporary ownership change was unwound. |
| `point-of-no-return` | `audit.log` | Records the explicit boundary after which rollback assumptions change. Render it as a high-signal change-control marker. |
| `undo` | `audit.undo.log` | Records an undo/reversal action. It is intentionally absent from the main `audit.log`; always inspect `audit.undo.log` before reporting that no undo occurred. |

These verbs are audit evidence, not Keeper Manifest manifest resources. They should be
handled as append-only facts about the migration run. Do not place secrets in
them; use references, fingerprints, Keeper UIDs only when allowed by the
sanitization policy, and redacted summaries.

## Managed-Company Correlation

Managed-company scoped undo events carry the managed-company identifier in:

```text
inputs.mc
```

Use `inputs.mc` as the correlation key when grouping undo evidence by managed
company. Do not infer managed-company scope from display names, free-form
messages, event order, or `audit.log` entries alone.

## Walking The Complete Chain

A complete consumer walk is:

1. Locate the run directory.
2. Verify and read `audit.log`. This file is mandatory for keeperCMD run-dir
   intake.
3. If `audit.undo.log` exists, verify and read it as its own chain.
4. Attach `source="audit.log"` or `source="audit.undo.log"` and the line
   number to every emitted event.
5. Use timestamps for reporting order only after both files verify. Preserve
   file order for forensic output.
6. For undo events, extract `inputs.mc` when present and keep it with the
   normalized event.

Absence of `audit.undo.log` means no undo sidecar was emitted in that run
directory. It does not fix the pre-1.7.6 coverage gap; version-aware consumers
should still mark older runs as incomplete for I3 audit coverage.

## Python Example

This example verifies both files with Keeper Manifest's audit verifier, then yields a
normalized event stream that keeps the source file, line number, verb, timestamp,
and managed-company correlation key.

```python
from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from keeper_manifest.cli.audit_chain import AuditChainCorrupt, explain_audit_log

def _verb(event: dict[str, Any]) -> str:
    for key in ("event", "operation", "subcommand", "command", "type", "action"):
        value = event.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return "unknown"

def _timestamp(event: dict[str, Any]) -> str | None:
    for key in ("timestamp", "time", "ts", "created_at"):
        value = event.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None

def _managed_company(event: dict[str, Any]) -> str | None:
    inputs = event.get("inputs")
    if not isinstance(inputs, dict):
        return None
    mc = inputs.get("mc")
    return mc if isinstance(mc, str) and mc.strip() else None

def read_i3_audit_history(run_dir: Path) -> Iterator[dict[str, Any]]:
    for source in ("audit.log", "audit.undo.log"):
        path = run_dir / source
        if source == "audit.undo.log" and not path.exists():
            continue
        if not path.exists():
            raise FileNotFoundError(path)

        result = explain_audit_log(path)
        if not result.ok:
            first = result.failures[0]
            raise AuditChainCorrupt(first.error or f"{source} failed verification")

        for line_no, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            line = raw_line.strip()
            if not line:
                continue
            event = json.loads(line)
            yield {
                "source": source,
                "line_no": line_no,
                "verb": _verb(event),
                "timestamp": _timestamp(event),
                "managed_company": _managed_company(event),
                "event": event,
            }

for entry in read_i3_audit_history(Path("./runs/acme-prod-2026-05-11")):
    print(
        entry["source"],
        entry["line_no"],
        entry["verb"],
        entry["timestamp"],
        entry["managed_company"],
    )
```

## Consumer Invariants

- Verify `audit.log` before trusting any run-dir artifact.
- Verify `audit.undo.log` independently when it exists.
- Never edit, reorder, truncate, or merge the two files.
- Never infer "no undo" from `audit.log` alone.
- Preserve `source` and `line_no` in downstream reports.
- Preserve `inputs.mc` for managed-company scoped undo correlation.
- Mark pre-1.7.6 runs as incomplete for I3 audit coverage.

## References

- `keeper-manifest audit explain RUN_DIR/audit.log --summary`
- `keeper-manifest audit explain RUN_DIR/audit.undo.log --summary`
- `keeper_manifest.cli.audit_chain.explain_audit_log`
- `keeper_tenant_migrate.integrations.dsk_hooks.get_audit_chain_tail`
