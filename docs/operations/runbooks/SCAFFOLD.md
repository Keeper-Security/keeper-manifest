# SCAFFOLD — `docs/operations/runbooks/`

## Purpose

Step-by-step incident and routine-operations runbooks. Each file is self-contained; an on-call operator should be able to follow it without external context.

## Files

| File | Trigger | Outcome |
|---|---|---|
| `01-routine-verification.md` | scheduled / pre-release | Confirms a recent run-dir verifies cleanly (audit chain, signatures, file contents). |
| `02-incident-suspect-marker.md` | `apply` halts on a suspect marker | Diagnose, classify, and clear or escalate the marker. |
| `03-rollback-after-failed-import.md` | failed `import` against live tenant | Restore tenant state and document the regression. |

## Where new work lands

| Change | Land here |
|---|---|
| New incident type | `NN-<short-slug>.md` with sections: trigger, symptoms, immediate actions, recovery, postmortem hooks. |
| Additional verification step | extend `01-routine-verification.md`; do not split into a new file unless the verb changes. |

## Sibling pointers

- Parent: [`../reference/SCAFFOLD.md`](../../reference/SCAFFOLD.md)
- Audit chain reference: [`../../architecture/audit-chain.md`](../../architecture/audit-chain.md)
- Signed-output contract: [`../output-contract-runbook.md`](../output-contract-runbook.md)

## Reasoning notes

Numbered prefixes preserve a stable index even when files are renamed. The runbook authoring pattern is: trigger → check → action → verify → escalate. Avoid editorialising; runbooks are read under pressure.
