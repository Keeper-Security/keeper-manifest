# SCAFFOLD — `keeper_manifest/core/schemas/_meta/`

## Purpose

Schema-level metadata extensions consumed by the validator and live-proof tooling. Every per-family schema must carry the extensions defined here as top-level annotations.

## Files

| File | Role |
|---|---|
| `x-keeper-live-proof.schema.json` | Schema for the `x-keeper-live-proof` annotation: live-tenant verification status (`supported` / `preview-gated` / `upstream-gap` / `scaffold-only` / `dropped-design`), evidence path, and `since_pin` (Commander SHA the status applies to). |

## Where to land new work

| Change | Land here |
|---|---|
| New cross-cutting schema annotation | `<x-keeper-...>.schema.json` here; reference from per-family schemas. |
| New live-proof status value | extend the `status` enum and document each value in the schema description. |
| New evidence type | extend `evidence` semantics; mirror in `keeper_manifest/cli/_live/transcript.py` and `docs/live-proof/`. |

## Hard rules

| Rule | Status | Evidence |
|---|---|---|
| Every per-family schema declares `x-keeper-live-proof.status` and `since_pin` | available | enforced by the validator + `tests/test_schema_live_proof_metadata.py` (or equivalent). |
| `evidence` must point to a sanitized transcript or literal `pending` | available | schema description; runtime checks in live-smoke. |

## Sibling pointers

- Parent: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Live runner: [`../../../cli/_live/SCAFFOLD.md`](../../../cli/_live/SCAFFOLD.md)
- Live-proof templates: [`../../../../docs/live-proof/SCAFFOLD.md`](../../../../docs/live-proof/SCAFFOLD.md)
- Decision basis: [`../../../../docs/adr/v2-roadmap-decisions.md`](../../../../docs/adr/v2-roadmap-decisions.md)

## Reasoning notes

Metadata is split out from per-family schemas so the validator only loads the extension definitions once and so reviewers can audit the cross-cutting annotation contract in one place.
