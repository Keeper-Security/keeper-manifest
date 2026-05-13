# SCAFFOLD — `keeper_manifest/cli/_live/`

## Purpose

Internal package backing the `keeper-manifest live-smoke` CLI verb. Owns the bootstrap → login → apply → diff → cleanup loop and writes a sanitized proof transcript to the path specified by a schema's `x-keeper-live-proof.evidence` field.

The leading underscore signals the package is not a public API. Only `keeper_manifest.cli.main` should import it.

## Files

| File | Role |
|---|---|
| `__init__.py` | Package marker + module overview. |
| `runbook.py` | Smoke-loop driver. Each phase gates on the prior phase; errors halt the loop with structured diagnostics. |
| `transcript.py` | Sanitized proof-transcript writer. Strips secrets, UIDs, and other non-portable values before emitting JSON. |

## Where to land new work

| Change | Land here |
|---|---|
| New live phase | `runbook.py`; add a phase function and gate it on prior success. |
| New redaction rule for proofs | `transcript.py`; cover with a test in `tests/test_live_smoke_*.py`. |
| New family proof template | `docs/live-proof/<family>.v1.sanitized.template.json`. |

## Hard rules

| Rule | Status | Evidence |
|---|---|---|
| No raw secrets / UIDs in transcripts | available | `transcript.py` redactor + tests under `tests/test_live_*`. |
| Loop halts on first failure | available | gated phases in `runbook.py`. |
| Public surface is the CLI verb only | available | leading-underscore package; no re-exports. |

## Sibling pointers

- Parent CLI scaffold: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Live-proof templates: [`../../../docs/live-proof/SCAFFOLD.md`](../../../docs/live-proof/SCAFFOLD.md)
- Runbook doc: [`../../../docs/operations/LIVE_TEST_RUNBOOK.md`](../../../docs/operations/LIVE_TEST_RUNBOOK.md)

## Reasoning notes

The split between `runbook.py` and `transcript.py` is intentional: the loop logic is reusable for in-process tests; the transcript writer is the single chokepoint for redaction. Live runs require real credentials, so the loop is parent-driven; the SDK owns sanitization to keep redaction logic close to the schema metadata that declares each evidence path.
