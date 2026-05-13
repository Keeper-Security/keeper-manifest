# Routine Verification

Use this runbook to verify a keeperCMD run-dir before importing or adopting
records with Keeper Manifest. Expected time: 5-10 minutes.

## Prerequisites

- Local Keeper Manifest checkout or installed `keeper-manifest` CLI.
- Read-only access to the run-dir.
- No pending operator decision to bypass hash, audit, or suspect-marker checks.
- A scratch directory outside the run-dir for generated reports.

## Decision Tree

| Condition | Action |
|---|---|
| `audit.log` fails | Stop and use the suspect-marker incident runbook if the failure suggests tampering. |
| `SHA256SUMS.txt` or `manifest.csv.sha256` fails | Stop; preserve the run-dir and request a fresh keeperCMD export. |
| Suspect rows are present | Stop unless the incident owner explicitly approves a nonzero threshold. |
| Dry-run import succeeds | Continue to manifest review and mock planning. |
| Mock plan shows unexpected creates/deletes | Hold before live adoption and review ownership assumptions. |

## Steps

```bash
export RUN_DIR=/path/to/keepercmd-run-dir
export REPORT_DIR=/tmp/keeper-manifest-verify-$(date -u +%Y%m%dT%H%M%SZ)
mkdir -p "$REPORT_DIR"
```

Verify the audit chain and keep the output:

```bash
keeper-manifest audit explain "$RUN_DIR/audit.log" --summary \
  | tee "$REPORT_DIR/audit-explain.txt"
```

Run the importer in dry-run mode. Keep the default suspect threshold of zero:

```bash
keeper-manifest import-from-keepercmd "$RUN_DIR" \
  --dry-run \
  --verbose \
  --output "$REPORT_DIR/adopted.yaml" \
  | tee "$REPORT_DIR/import-dry-run.txt"
```

Validate and plan the generated manifest with the mock provider:

```bash
keeper-manifest validate "$REPORT_DIR/adopted.yaml" \
  | tee "$REPORT_DIR/validate.txt"

keeper-manifest --provider mock plan "$REPORT_DIR/adopted.yaml" --json \
  | tee "$REPORT_DIR/plan.json"
```

Record the exact Keeper Manifest version:

```bash
keeper-manifest --version | tee "$REPORT_DIR/keeper-manifest-version.txt"
```

## Verification

The run passes only when:

- `keeper-manifest audit explain` exits `0`.
- `keeper-manifest import-from-keepercmd --dry-run` exits `0`.
- The import summary shows `suspect=0`.
- `keeper-manifest validate` exits `0`.
- The mock plan has the expected create/update/delete counts.

## Rollback

Routine verification does not mutate Keeper. Delete only scratch files:

```bash
rm -rf "$REPORT_DIR"
```

Do not delete the original run-dir if it was part of an approval or incident
record.

## Escalation Contacts

| Role | Contact |
|---|---|
| Keeper Manifest operator | `<operator-name>` |
| Keeper tenant owner | `<tenant-owner>` |
| Security reviewer | `<security-reviewer>` |

## See also

- [Observability](../observability.md) for JSON logs and correlation IDs.
- [Incident suspect-marker runbook](02-incident-suspect-marker.md) for fail-closed marker cases.
- [Rollback after failed import](03-rollback-after-failed-import.md) for recovery steps.
