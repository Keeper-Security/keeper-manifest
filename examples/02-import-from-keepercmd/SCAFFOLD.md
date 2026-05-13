# SCAFFOLD — `examples/02-import-from-keepercmd/`

## Purpose

Walkthrough #2: convert a keeperCMD migration run-dir into a reviewable `keeper-vault.v1` manifest, then validate and mock-plan it.

## Files

| File | Role |
|---|---|
| `README.md` | Step-by-step walkthrough (10–15 min). |
| `fixtures/synthetic-run-dir/` | Sanitised three-record run-dir (two logins + one secure note). |

## Run it

```bash
keeper-manifest import-from-keepercmd \
  examples/02-import-from-keepercmd/fixtures/synthetic-run-dir \
  --dry-run --output /tmp/keepercmd-imported.yaml

keeper-manifest validate /tmp/keepercmd-imported.yaml
keeper-manifest --provider mock plan /tmp/keepercmd-imported.yaml --json | jq '.summary'
```

Expected mock-plan summary: `create=3, update=0, delete=0, conflict=0, noop=0`.

## Where to land new work

| Change | Land here |
|---|---|
| New record-type conversion example | extend `fixtures/synthetic-run-dir/`; explain in `README.md`. |
| New custom-type resolution path | document in `README.md` "What changes for a real tenant" section; mirror in `keeper_manifest/cli/cmd_import_from_keepercmd.py`. |

## Sibling pointers

- Parent: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Previous walkthrough: [`../01-verify-existing-rundir/SCAFFOLD.md`](../01-verify-existing-rundir/SCAFFOLD.md)
- Next walkthrough: [`../03-rehearse-vs-apply/SCAFFOLD.md`](../03-rehearse-vs-apply/SCAFFOLD.md)
- CLI command: [`../../keeper_manifest/cli/cmd_import_from_keepercmd.py`](../../keeper_manifest/cli/cmd_import_from_keepercmd.py)

## Reasoning notes

The synthetic fixture exercises the two most common record types and ensures the importer's UID-mapping logic stays observable in walkthroughs. Larger or more diverse corpora belong in `tests/integration/`.
