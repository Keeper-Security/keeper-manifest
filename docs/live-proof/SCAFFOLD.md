# SCAFFOLD — `docs/live-proof/`

## Purpose

Sanitized templates and instructions for live-proof transcripts written by `keeper-manifest live-smoke`. Live-proof transcripts capture an actual round-trip apply against a real Keeper environment with secrets/UIDs stripped, providing evidence that a manifest family applies end-to-end.

## Files

| File | Role |
|---|---|
| `README.md` | How to capture, redact, and submit a live-proof transcript. |
| `2026-06-03-lab-live-proof.md` | Sanitized Phase G lab evidence summary: plan, live tests, enterprise online validate, and SaaS rotation gap. |
| `2026-06-03-msp-live-proof.md` | Sanitized Phase G MSP evidence summary: plan-level MSP family proof. |
| `keeper-vault.v1.sanitized.template.json` | Template for `keeper-vault.v1` proof; copy and fill in once a redacted run completes. |

## Where new work lands

| Change | Land here |
|---|---|
| New family proof template | `<family>.v1.sanitized.template.json` plus a row in the README index. |
| Captured proof artifact | created by `live-smoke` at the path in the family schema's `x-keeper-live-proof.evidence` field; **never commit raw proofs containing UIDs or secrets**. |

## Sibling pointers

- Parent: [`../reference/SCAFFOLD.md`](../reference/SCAFFOLD.md)
- Live runner code: [`../../keeper_manifest/cli/_live/SCAFFOLD.md`](https://github.com/Keeper-Security/keeper-manifest/blob/main/keeper_manifest/cli/_live/SCAFFOLD.md)
- Live-test runbook: [`../operations/LIVE_TEST_RUNBOOK.md`](../operations/LIVE_TEST_RUNBOOK.md)
- Live-proof schema metadata: [`../../keeper_manifest/core/schemas/_meta/SCAFFOLD.md`](https://github.com/Keeper-Security/keeper-manifest/blob/main/keeper_manifest/core/schemas/_meta/SCAFFOLD.md)

## Reasoning notes

Templates are intentionally checked in; raw transcripts are not. The redactor in `keeper_manifest/cli/_live/transcript.py` is the source of truth for what gets stripped. Schema-side enforcement comes from the `x-keeper-live-proof` extension consumed at validate time.
