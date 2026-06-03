# Audit Log Forensics

Time: 5-10 minutes.

This example uses `keeper-manifest audit explain` to inspect a legacy migration audit chain and
locate a corrupted audit entry.

## Fixture

`fixtures/corrupt-audit.log` contains three legacy migration-style audit events. Line
2 was changed after signing, so its signature no longer matches the JSON body.

## Step 1: inspect the chain

```bash
pip install -e ".[dev]"
keeper-manifest audit explain examples/04-audit-log-forensics/fixtures/corrupt-audit.log --summary
```

Expected result: exit code `5`, with line 2 shown as `FAIL` for a `signature
mismatch` and line 3 shown as a downstream `prev_hash mismatch`.

## Step 2: preserve a forensic report

```bash
mkdir -p /tmp/keeper-manifest-audit-case
keeper-manifest audit explain examples/04-audit-log-forensics/fixtures/corrupt-audit.log --summary \
  >/tmp/keeper-manifest-audit-case/audit-explain.txt 2>&1 || true
shasum -a 256 examples/04-audit-log-forensics/fixtures/corrupt-audit.log \
  >/tmp/keeper-manifest-audit-case/audit-log.sha256
```

## Step 3: compare with a clean fixture

The first example includes a clean chain:

```bash
keeper-manifest audit explain examples/01-verify-existing-rundir/fixtures/demo-run-dir/audit.log --summary
```

Expected result: exit code `0` and `audit chain verified`.

## Step 4: next operator action

Do not import from a run-dir whose audit chain is corrupt. Preserve the run-dir,
open an incident ticket, and request a fresh migration export from the source
tenant.
