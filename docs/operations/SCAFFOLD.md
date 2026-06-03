# SCAFFOLD — `docs/operations/`

## Purpose

Operator-facing references: signed-output contract, file-locking model, structured logging, publishing flow, and incident runbooks.

## Files

| File | Role |
|---|---|
| `output-contract-runbook.md` | OUTPUT_CONTRACT v1.2 acceptance + change-management runbook. |
| `file-locking.md` | How concurrent `keeper-manifest` invocations are serialized via lockfiles. |
| `observability.md` | Structured-logging contract (`KEEPER_MANIFEST_JSON_LOGS=1`), correlation IDs, log-event taxonomy. |
| `publishing.md` | PyPI release + container publish steps; signing + verification workflow. |
| `runbooks/` | Incident runbooks (verification, suspect markers, rollback). See [`runbooks/SCAFFOLD.md`](runbooks/SCAFFOLD.md). |

## Where new work lands

| Change | Land here |
|---|---|
| New incident scenario | `runbooks/<NN>-<scenario>.md` and link from the runbooks scaffold. |
| New signed artifact contract | extend `output-contract-runbook.md` with a versioned section. |
| New log event | document in `observability.md` and add a producer test. |

## Sibling pointers

- Parent: [`../reference/SCAFFOLD.md`](../reference/SCAFFOLD.md)
- Security: [`../security/SCAFFOLD.md`](../security/SCAFFOLD.md) *(if present)*, otherwise [`../security/`](../security/)
- Observability code: [`../../keeper_manifest/_obs/SCAFFOLD.md`](https://github.com/Keeper-Security/keeper-manifest/blob/main/keeper_manifest/_obs/SCAFFOLD.md)
- Live tests: [`./LIVE_TEST_RUNBOOK.md`](./LIVE_TEST_RUNBOOK.md)

## Reasoning notes

Operator docs explain steady-state and incident response. Anything that is design intent goes in `../adr/`; anything explaining a feature's end-user behaviour stays in the top-level docs.
