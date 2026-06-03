# SCAFFOLD — `keeper_manifest/cli/_report/`

## Purpose

Internal helpers for the `keeper-manifest report` family of CLI verbs. Each module wraps a Commander `keeper` batch-mode invocation, parses the JSON output, redacts secrets/UIDs, and returns rows for the renderer.

The leading underscore signals the package is not a public API. Only `keeper_manifest.cli.main` and tests should import it.

## Files

| File | Role |
|---|---|
| `runner.py` | Subprocess invocation of `keeper` in batch mode; session-retry heuristics; JSON-array extraction. |
| `common.py` | Shared parsing + redaction helpers used across report types. |
| `compliance.py` | `report compliance` adapter. |
| `ksm_usage.py` | `report ksm-usage` adapter. |
| `password.py` | `report password` adapter. |
| `personal_shared.py` | `report personal-shared-candidates` adapter (Capability 6). |
| `role_report.py` | `report role` adapter. |
| `risk.py` | `report risk-report` adapter. |
| `security_audit.py` | `report security-audit` adapter. |
| `team_report_cmd.py` | `report team` Click command wiring. |
| `team_roles.py` | `report team-roles` adapter. |
| `vault_health.py` | `report vault-health` adapter. |

## Where to land new work

| Change | Land here |
|---|---|
| New `report <kind>` verb | new `<kind>.py` adapter + Click command in `main.py`; reuse `runner.py`. |
| New redaction rule for report rows | `common.py`; add a regression in `tests/test_report_*.py`. |
| Session-retry change | `runner.py`; mirror in `commander_cli` provider (`SESSION_TOKEN_EXPIRED`). |

## Hard rules

| Rule | Status | Evidence |
|---|---|---|
| Reports never log raw UIDs unless `--quiet` is unset *and* user opted in | available | `--quiet` UID handling in `common.py` + `main.py`. |
| Subprocess timeout enforced | available | `_KEEPER_REPORT_TIMEOUT_SECONDS` in `runner.py`. |
| JSON parsing tolerates Commander preamble lines | available | `extract_json_array_stdout` in `runner.py`. |

## Sibling pointers

- Parent CLI scaffold: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- CLI entrypoint: [`../main.py`](../main.py)
- Report tests: `tests/test_report_*.py`

## Reasoning notes

Reports are read-only and run against a logged-in Commander session; they do not pass through the plan/apply pipeline. The package isolates parsing + redaction so the Click layer stays thin and so that adding a new report only requires one new adapter file plus its test.
