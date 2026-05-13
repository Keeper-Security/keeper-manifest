# Import from keeperCMD into a Keeper Manifest manifest

Time: 10-15 minutes.

This example turns a keeperCMD migration run-dir into a `keeper-vault.v1`
manifest you can review, commit, and plan with Keeper Manifest.

## Fixture

`fixtures/synthetic-run-dir/` is a sanitised three-record run-dir produced by an upstream Keeper migration tool. It has two login records and one secure note.

## Generate the manifest

From the repository root:

```bash
pip install -e ".[dev]"
keeper-manifest import-from-keepercmd \
  examples/02-import-from-keepercmd/fixtures/synthetic-run-dir \
  --dry-run \
  --output /tmp/keepercmd-imported.yaml
```

Open the generated manifest:

```bash
sed -n '1,120p' /tmp/keepercmd-imported.yaml
```

You should see `schema: keeper-vault.v1` and three records with uid_refs based
on the keeperCMD source UIDs.

## Validate and plan

```bash
keeper-manifest validate /tmp/keepercmd-imported.yaml
keeper-manifest --provider mock plan /tmp/keepercmd-imported.yaml --json | jq '.summary'
```

Expected mock-plan summary:

```json
{
  "create": 3,
  "update": 0,
  "delete": 0,
  "conflict": 0,
  "noop": 0
}
```

## What changes for a real tenant

Use the same command shape with your real keeperCMD run-dir. Keep
`--dry-run` until the generated manifest is reviewed. If your run-dir includes
admin-defined custom record types, pass `--commander-config` so Keeper Manifest can resolve
field definitions from Commander when available.
