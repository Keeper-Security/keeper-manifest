# Rehearse versus apply

Time: 10-15 minutes.

This example shows the boundary between rehearsal output, Keeper Manifest dry-runs, and
actual mutation.

## Fixture

`fixtures/demo-run-dir/` is the same sanitized keeperCMD-style run-dir used in
the first example.

## Step 1: rehearse by importing with `--dry-run`

```bash
pip install -e ".[dev]"
keeper-manifest import-from-keepercmd \
  examples/03-rehearse-vs-apply/fixtures/demo-run-dir \
  --dry-run \
  --output /tmp/rehearsed-vault.yaml
```

This verifies the run-dir and writes a manifest. It does not write Keeper
ownership markers.

## Step 2: plan the generated manifest

```bash
keeper-manifest validate /tmp/rehearsed-vault.yaml
keeper-manifest --provider mock plan /tmp/rehearsed-vault.yaml --json | jq '.summary'
```

With the mock provider, the fixture plans as three creates and zero conflicts.

## Step 3: understand the apply boundary

There are two separate apply-like actions:

| Command | Mutates Keeper? | Use when |
|---|---:|---|
| `keeper-manifest import-from-keepercmd RUN_DIR --dry-run --output out.yaml` | No | Verify keeperCMD artifacts and render a Keeper Manifest manifest. |
| `keeper-manifest import-from-keepercmd RUN_DIR --auto-approve` | Yes | Write Keeper Manifest ownership markers to the live target records from the run-dir. |
| `keeper-manifest --provider mock apply out.yaml --dry-run` | No | Exercise the Keeper Manifest apply path without touching a tenant. |
| `keeper-manifest --provider commander apply out.yaml --auto-approve` | Yes | Converge live Keeper state to the reviewed manifest. |

For a real tenant, do not run either mutating command until the manifest diff is
reviewed and the Commander session is pointed at the intended tenant.

## Optional JUnit rehearsal stub

`keeper-manifest rehearse-report` currently has a JUnit-capable stub while the
full drift report is wired:

```bash
keeper-manifest rehearse-report \
  examples/03-rehearse-vs-apply/fixtures/demo-run-dir \
  --format junit \
  --output /tmp/rehearse-report.xml
```

The XML marks the rehearsal checks as skipped until the full drift report is
implemented.
