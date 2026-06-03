# SCAFFOLD — `examples/reports/`

## Purpose

Sample report outputs from `keeper-manifest report` verbs. Used as documentation references and as snapshot fixtures in tests.

## Files

| File | Source verb |
|---|---|
| `personal-shared-sample-output.json` | `keeper-manifest report personal-shared-candidates --json` (Capability 6) — scored personal-vault records exhibiting shared-secret behaviour. |

## Where to land new work

| Change | Land here |
|---|---|
| New report sample | `<verb>-sample-output.json`; one record per row, redacted UIDs/emails. |
| New report snapshot test | `tests/test_report_<verb>.py` referencing the sample file. |

## Sibling pointers

- Parent: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Report subpackage: [`../../keeper_manifest/cli/_report/SCAFFOLD.md`](../../keeper_manifest/cli/_report/SCAFFOLD.md)
- Capability matrix: [`../../docs/capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../../docs/capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md)

## Reasoning notes

Sample outputs are stable across releases; treat them as part of the public contract for report consumers. UID/email values are placeholders, never extracted from a real tenant.
