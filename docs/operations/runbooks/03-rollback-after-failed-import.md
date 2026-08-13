# Rollback After Failed Import

Use this runbook when `keeper-manifest adopt` fails after verification has
started or after marker writes were attempted.

## Prerequisites

- The exact import command and console output.
- The run-dir used for the import.
- A current Keeper Commander session for the target tenant.
- Approval from the tenant owner before removing any live marker.

## Decision Tree

| Failure Point | Action |
|---|---|
| Failure before confirmation | No live rollback needed; preserve logs and rerun dry-run after fixing input. |
| Failure during dry-run | No live rollback needed; inspect artifact and validation errors. |
| Failure after marker confirmation | Inventory affected records and remove only partial Keeper Manifest markers after approval. |
| Unsure whether markers were written | Treat as partial write until live export proves otherwise. |

## Steps

Capture the failure context:

```bash
export RUN_DIR=/path/to/migration-run-dir
export CASE_ID=Keeper Manifest-ROLLBACK-000
export WORK=/tmp/$CASE_ID
mkdir -p "$WORK"

keeper-manifest adopt "$RUN_DIR" --dry-run --verbose \
  >"$WORK/recheck-dry-run.txt" 2>&1 || true
```

Identify paired rows from the run-dir manifest:

```bash
cp "$RUN_DIR/manifest.csv" "$WORK/manifest.csv"
awk -F, 'NR==1 || /./ {print}' "$WORK/manifest.csv" > "$WORK/paired-rows.csv"
```

Export the affected target records using the approved Keeper Commander process.
Store exports in:

```bash
mkdir -p "$WORK/live-after-failure"
```

Compare the live export with the run-dir evidence and identify records that
have a partial `keeper_declarative_manager` marker while marker adoption remains
incomplete. Those records stay outside Keeper Manifest ownership until the
approved marker repair completes.

## Marker Removal

Remove markers only after approval. Prefer a targeted Commander operation for
the affected record UIDs. Keep a before and after export for every record:

```bash
shasum -a 256 "$WORK"/live-after-failure/* \
  | tee "$WORK/live-after-failure.sha256"
```

After removal, export the same records again:

```bash
mkdir -p "$WORK/live-after-rollback"
shasum -a 256 "$WORK"/live-after-rollback/* \
  | tee "$WORK/live-after-rollback.sha256"
```

## Verification

The rollback is complete when:

- Every affected record has an approved before/after export.
- Removed fields match only the Keeper Manifest ownership marker values in scope.
- `keeper-manifest adopt "$RUN_DIR" --dry-run --verbose` exits `0` or fails
  with the original non-marker input issue.
- The incident or change ticket includes hashes of all evidence files.

## Rollback of This Rollback

If a marker was removed incorrectly, restore it from the before-export only
after tenant-owner approval. Record the restored value and rerun:

```bash
keeper-manifest adopt "$RUN_DIR" --dry-run --verbose
```

## Escalation Contacts

| Role | Contact |
|---|---|
| Change approver | `<change-approver>` |
| Keeper tenant owner | `<tenant-owner>` |
| Keeper Manifest maintainer | `<keeper-manifest-maintainer>` |
| Security reviewer | `<security-reviewer>` |

## See also

- [Routine verification](01-routine-verification.md) for post-rollback checks.
- [Incident suspect-marker runbook](02-incident-suspect-marker.md) for ownership-marker incidents.
- [Migration from raw migration tool](../../integrations/migration-from-raw-migrate.md) for run-dir intake boundaries.
