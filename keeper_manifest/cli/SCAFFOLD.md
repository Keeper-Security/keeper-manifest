# SCAFFOLD - keeper_manifest/cli

This scaffold explains what this directory contains and where related work should land.

## Purpose

This folder owns the `keeper-manifest` command-line surface, exit-code contract, renderers, report wrappers, and command modules that bridge manifests to core planning and provider execution.

**Subpackage additions:**

| Subpackage | Role |
|---|---|
| `_run/` | Agent identity broker subpackage — `keeper-manifest run`. See `_run/SCAFFOLD.md`. |
| `_precommit/` | Pre-commit secret intercept subpackage — `keeper-manifest pre-commit`. See `_precommit/SCAFFOLD.md`. |

## Key files

| File | Role |
|---|---|
| `main.py` | Click root command plus `validate`, `plan`, `diff`, `apply`, `import`, reports, webui, and provider dispatch. |
| `renderer.py` | Rich human-readable tables for plan, diff, and apply outcomes. |
| `cmd_import_from_keepercmd.py` | Converts keeperCMD run directories into Keeper Manifest manifests with audit/SHA checks. |
| `cmd_verify.py` | Verifies keeperCMD run-dir integrity. |
| `cmd_audit.py` / `audit_chain.py` | Explains and verifies audit-log chains. |
| `cmd_rehearse_report.py` | Builds rehearsal drift reports and JUnit output. |
| `cmd_bundle.py`, `cmd_discover.py`, `cmd_scan.py` | Secondary CLI workflows for bundles, discovery, and scans. |
| `cmd_pull.py` | `keeper-manifest pull` — reads `keeper-manifest-spec.v1` manifests back from the Keeper Vault and writes the live YAML to disk. |
| `cmd_ksm_ref.py` | `keeper-manifest ksm-ref` group — Tier-2 credential reference workflow. Subcommands: `list`, `show`, `scan`, `inject` (with `--interactive`, `--auto-match`, `--dry-run`). Never prints credential values. |
| `cmd_migrate.py` | `keeper-manifest migrate` group — automated migration from a legacy codebase to KSM. Subcommands: `scan`, `plan`, `apply` (dry-run default), `inject-sdk`. Backed by `keeper_manifest/migrate/`. |
| `_report/` | Redacted Commander report adapters. |
| `_live/` | Live-run transcript and runbook helpers. |
| `_run/` | Agent identity broker subpackage — `keeper-manifest run` (Capability 2). |
| `_precommit/` | Pre-commit secret intercept subpackage — `keeper-manifest pre-commit` (Capability 5). |

**New CLI verbs:**

| Verb | Exit codes | Machine flag | Notes |
|---|---|---|---|
| `run` | 0/1/3 | `--dry-run`, `--audit-sink` | Agent identity broker — reads `ai-token.v1` manifest, acquires KSM creds, audits, injects env, exec-replaces process. |
| `keeper-run` | passthrough | – | Commander CLI passthrough — formerly `keeper-manifest run`; renamed to free the `run` verb. |
| `pre-commit scan` | 0/1 | – | Scans staged diff for secrets; never echoes raw values. |
| `pre-commit install` | 0/1 | – | Wires `.git/hooks/pre-commit` to call `keeper-manifest pre-commit scan`. |
| `pre-commit emit-manifest` | 0/1 | – | Generates `ksm-reference.v1` manifest fragment for detected secrets. |
| `report personal-shared-candidates` | 0/1 | `--json` | Scores personal-vault records exhibiting shared-secret behaviour (Capability 6). |
| `ksm-ref list` | 0/1 | `--json` | Lists KSM records visible to the current app — no values printed. |
| `ksm-ref show UID` | 0/1 | `--json` | Prints copy-paste `password_ksm_ref` / `value_ksm_ref` notations for one record. |
| `ksm-ref scan MANIFEST` | 0/2 | `--json`, `--show-linked` | Reports credential fields by pattern (plain / empty / generate / ksm_ref / env_ref). Exit 2 when any plain values found. |
| `ksm-ref inject MANIFEST` | 0/1 | `--interactive`, `--auto-match`, `--dry-run`, `--output` | Rewrites a manifest in-place to add `password_ksm_ref` / `value_ksm_ref` notations. |
| `migrate scan PATH` | 0/2 | `--json`, `--min-confidence`, `--type` | Scans a codebase for hardcoded credentials. Exit 2 when CRITICAL findings present. |
| `migrate plan PATH` | 0/1 | `--json`, `--output`, `--app-name` | Generates `vault-import.yaml` + `rewrite-plan.json` + `uid-map.yaml` (with `PASTE_UID_HERE` placeholders) + `MIGRATION-GUIDE.md`. |
| `migrate apply PLAN_DIR` | 0/1 | `--dry-run`/`--no-dry-run`, `--uid-map`, `--mode`, `--no-backup` | Rewrites source files using a saved plan. **Dry-run by default.** Writes `.ksm-backup` siblings unless `--no-backup`. |
| `migrate inject-sdk PATH` | 0/1 | `--language`, `--output`, `--plan` | Writes language-specific KSM bootstrap files (python / node / java / go / shell / ruby / dotnet). |

## Relationships

**Imported by:** console scripts, tests, `keeper_manifest/shim/`, and `webui/` through subprocess or dispatch.

**Imports from:** `keeper_manifest.core.*` for semantics, `keeper_manifest.providers.*` for provider creation, Click/Rich, and selected Commander-facing helpers.

## Entry points for agents

When you need to add or alter a CLI verb -> start at `main.py` or the nearest `cmd_*.py` module.

When you need to preserve machine output -> start at `_plan_to_dict`, report emitters, or the command-specific JSON renderer.

When you need to debug exit codes -> start at `main.py` constants and `docs/VALIDATION_STAGES.md`.

When you need web UI behavior -> start in `webui/`, then check `main.py:_dispatch_webui`.

## Do NOT touch without review

- Exit-code constants and overload semantics - CI and agents depend on them.
- `apply --dry-run` parity with `plan` - changing it breaks safety expectations.
- Report redaction and `--quiet` UID handling - these are leak controls.
- keeperCMD importer path checks - symlink/path traversal defenses are deliberate.
- `--auto-approve` / `--allow-delete` wiring - mutating safety contract.

## Design requirements check

| Requirement | Status | Notes |
|---|---|---|
| Stable machine-readable output | PASS | JSON paths exist for plan, validate, and reports. |
| Human-readable operator output | PASS | Rich renderer covers major flows. |
| Mutations gated by plan semantics | PASS | Apply routes through plan/provider flow. |
| Command size manageable | PARTIAL | `main.py` is large; new isolated verbs should live in `cmd_*.py`. |

## Reasoning notes

The CLI is intentionally the public contract even when web UI, MCP, or shim layers exist. Agents should avoid reimplementing command semantics elsewhere; call the CLI or core/provider APIs and keep exit-code behavior synchronized with docs and tests.
