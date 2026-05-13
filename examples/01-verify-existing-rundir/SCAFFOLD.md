# SCAFFOLD — `examples/01-verify-existing-rundir/`

## Purpose

Walkthrough #1 in the numbered example series. Verifies an existing keeperCMD run-dir end-to-end (audit chain, checksum sidecars, contract version, manifest CSV, paired records) without writing anything to Keeper.

## Files

| File | Role |
|---|---|
| `README.md` | Step-by-step walkthrough (5–10 min). |
| `fixtures/demo-run-dir/` | Sanitised run-dir: `inventory.json`, `manifest.csv`, `manifest.csv.sha256`, `records_import.json`, `audit.log`, `SHA256SUMS.txt`. |

## Run it

```bash
keeper-manifest import-from-keepercmd \
  examples/01-verify-existing-rundir/fixtures/demo-run-dir \
  --dry-run --verbose \
  --output /tmp/keeper-manifest-import.yaml
```

Expected: audit chain verified, sha256 verified, 3 paired adoption candidates, manifest written to `/tmp/`.

## Where to land new work

| Change | Land here |
|---|---|
| New verification step in walkthrough | `README.md`; mirror in `keeper_manifest/cli/cmd_import_from_keepercmd.py` only if it changes the verb's behaviour. |
| New corrupt-fixture variant | new sibling fixture directory; add a negative-path snippet to `README.md`. |

## Sibling pointers

- Parent: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Next walkthrough: [`../02-import-from-keepercmd/SCAFFOLD.md`](../02-import-from-keepercmd/SCAFFOLD.md)
- CLI command: [`../../keeper_manifest/cli/cmd_import_from_keepercmd.py`](../../keeper_manifest/cli/cmd_import_from_keepercmd.py)
- Audit-chain reference: [`../../docs/architecture/audit-chain.md`](../../docs/architecture/audit-chain.md)

## Reasoning notes

The fixture is intentionally small (3 records) to keep the walkthrough fast and the failure modes obvious. Do not enlarge it; for stress testing, use `tests/perf/`.
