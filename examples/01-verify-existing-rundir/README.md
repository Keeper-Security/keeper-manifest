# Verify an existing keeperCMD run-dir

Time: 5-10 minutes.

This walkthrough verifies a keeperCMD run-dir and renders the Keeper Manifest adoption
manifest without writing anything to Keeper.

## Fixture

`fixtures/demo-run-dir/` is a small sanitised run-dir produced by an upstream Keeper migration tool. It contains:

- `inventory.json`
- `manifest.csv`
- `manifest.csv.sha256`
- `records_import.json`
- `audit.log`
- `SHA256SUMS.txt`

## Run it

From the repository root:

```bash
pip install -e ".[dev]"
keeper-manifest import-from-keepercmd \
  examples/01-verify-existing-rundir/fixtures/demo-run-dir \
  --dry-run \
  --verbose \
  --output /tmp/keeper-manifest-import.yaml
```

Expected result:

- `audit.log: chain verified`
- `manifest.csv.sha256` passes
- `sha256 (python fallback): all entries verified`
- the summary table shows `3` paired adoption candidates
- `/tmp/keeper-manifest-import.yaml` is written

## Interpret the output

The dry-run import is the Keeper Manifest verification pass for keeperCMD artifacts. It
checks the audit chain, checksum sidecars, contract version, manifest CSV, and
paired record rows. It does not write ownership markers.

If the command exits non-zero, inspect the first `error:` or `audit chain
corrupt:` line. Do not bypass `--skip-audit-verify` or `--skip-sha256` for a
real run-dir unless you are intentionally testing failure handling.
