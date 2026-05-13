# SCAFFOLD — `examples/03-rehearse-vs-apply/`

## Purpose

Walkthrough #3: explain the boundary between rehearsal output, dry-runs, and actual mutation. Establishes the `import --dry-run` / `plan` / `apply --dry-run` / `apply` matrix that the rest of the docs assume.

## Files

| File | Role |
|---|---|
| `README.md` | Step-by-step walkthrough (10–15 min). |
| `fixtures/demo-run-dir/` | Same sanitised run-dir as walkthrough #1; reused so behavioural differences between commands stand out. |

## Run it

Three steps in order: rehearse with `import --dry-run`, plan with `--provider mock`, then study the apply matrix in the README before running anything against a real tenant.

## Where to land new work

| Change | Land here |
|---|---|
| New rehearse-vs-apply boundary | extend the matrix table in `README.md`. |
| New JUnit / report stub behaviour | document in the "Optional JUnit rehearsal stub" section; mirror in `keeper_manifest/cli/cmd_rehearse_report.py`. |

## Sibling pointers

- Parent: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Previous: [`../02-import-from-keepercmd/SCAFFOLD.md`](../02-import-from-keepercmd/SCAFFOLD.md)
- Next: [`../04-audit-log-forensics/SCAFFOLD.md`](../04-audit-log-forensics/SCAFFOLD.md)
- CLI commands: [`../../keeper_manifest/cli/cmd_import_from_keepercmd.py`](../../keeper_manifest/cli/cmd_import_from_keepercmd.py), [`../../keeper_manifest/cli/cmd_rehearse_report.py`](../../keeper_manifest/cli/cmd_rehearse_report.py)
- Apply contract: [`../../docs/architecture/data-flow.md`](../../docs/architecture/data-flow.md)

## Reasoning notes

The rehearsal/apply matrix is the most-cited contract in onboarding. Keep the table short and explicit; resist adding "advanced" rows here — they belong in `docs/`.
