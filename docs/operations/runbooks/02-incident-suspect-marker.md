# Incident: Suspect Marker

Use this runbook when `keeper-manifest adopt` reports suspect rows,
corrupt record-export marker evidence, or an audit-chain failure near adoption.

## Prerequisites

- Access to the original run-dir and the command output that reported the issue.
- Authority to pause adoption for the affected tenant.
- A write-protected evidence location.
- No live mutation until the incident owner approves a path.

## Decision Tree

| Signal | Action |
|---|---|
| One or more rows are marked suspect | Preserve evidence, identify the source and target records, and do not override the threshold yet. |
| Record-export JSON is unreadable | Treat as suspect because importer behavior is fail-closed. |
| `audit.log` chain is corrupt | Treat as possible artifact tampering; preserve the whole run-dir. |
| Suspect marker is expected and documented | Require written approval before rerunning with `--suspect-threshold N`. |
| Suspect marker is unexplained | Escalate to tenant owner and security reviewer. |

## Steps

Create an evidence bundle without modifying the run-dir:

```bash
export RUN_DIR=/path/to/migration-run-dir
export CASE_ID=Keeper Manifest-INCIDENT-000
export EVIDENCE=/tmp/$CASE_ID
mkdir -p "$EVIDENCE"

tar --format=ustar -czf "$EVIDENCE/run-dir.tgz" -C "$(dirname "$RUN_DIR")" "$(basename "$RUN_DIR")"
shasum -a 256 "$EVIDENCE/run-dir.tgz" | tee "$EVIDENCE/run-dir.tgz.sha256"
```

Capture Keeper Manifest forensic output:

```bash
keeper-manifest audit explain "$RUN_DIR/audit.log" --summary \
  >"$EVIDENCE/audit-explain.txt" 2>&1 || true

keeper-manifest adopt "$RUN_DIR" --dry-run --verbose \
  >"$EVIDENCE/import-dry-run.txt" 2>&1 || true
```

List suspect indicators for review:

```bash
# `find -P` keeps the explicitly untrusted run-dir from following symlinks
# into files outside the evidence boundary.
find -P "$RUN_DIR" -type f -print0 \
  | xargs -0 grep -niE 'suspect|keeper_declarative_manager|ownership' \
  >"$EVIDENCE/suspect-grep.txt" || true
```

Open an incident ticket with:

- `run-dir.tgz.sha256`
- `audit-explain.txt`
- `import-dry-run.txt`
- suspected source and target record UIDs
- the operator decision needed

## Verification

Before any rerun with a nonzero suspect threshold:

- The tenant owner confirms the existing marker is legitimate.
- Security reviewer accepts the artifact evidence.
- The rerun command uses the smallest explicit threshold:

```bash
keeper-manifest adopt "$RUN_DIR" \
  --dry-run \
  --suspect-threshold 1 \
  --verbose
```

## Rollback

If any marker write occurred before the incident was recognized:

1. Stop further Keeper Manifest commands for the tenant.
2. Export the affected target records through Keeper Commander.
3. Compare custom fields before and after the suspected write.
4. Remove only the Keeper Manifest ownership marker values approved by the tenant owner.
5. Re-run routine verification with `--dry-run`.

Do not mass-delete custom fields. Ownership evidence can overlap with valid
Keeper Manifest-managed state.

## Escalation Contacts

| Role | Contact |
|---|---|
| Incident commander | `<incident-commander>` |
| Keeper tenant owner | `<tenant-owner>` |
| Keeper Manifest maintainer | `<keeper-manifest-maintainer>` |
| Security reviewer | `<security-reviewer>` |

## See also

- [Routine verification](01-routine-verification.md) for the baseline checks to preserve.
- [Rollback after failed import](03-rollback-after-failed-import.md) for recovery sequencing.
- [ADR-0005](../../adr/ADR-0005-fail-closed-suspect-markers.md) for the fail-closed decision.
