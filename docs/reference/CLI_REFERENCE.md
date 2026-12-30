---
title: CLI reference
description: Complete Keeper Manifest command reference (aligned with docs.keeper.io).
---

# All Commands

## Command reference - the complete verb list

Every Keeper Manifest command, grouped by what you're trying to do.

Run any command with `--help` for its full options.

Global flags go **before** the command: `keeper-manifest --provider commander diff env.yaml`. The main ones are `--provider {mock,commander,service}` (or `KEEPER_MANIFEST_PROVIDER`) and `--folder-uid`. Set `KEEPER_BIN=/abs/path/to/keeper` to pin a trusted Keeper Commander executable explicitly.

For convenience, `--provider {mock,commander,service}` is also accepted **after** `validate`, `plan`, `apply`, `diff`, `audit` (and `audit nhi`), and `report` (group and subcommands). `--folder-uid` is accepted before **or** after `validate`, `plan`, `apply`, and `diff`. Two exceptions apply:

- **`keeper-run`:** `--provider commander` **must** appear before `keeper-run` (arguments after `keeper-run` are forwarded verbatim to Commander; placing `--provider` after `keeper-run` exits with a placement hint). On Windows, single-string commands are parsed with `shlex.split(..., posix=False)` to preserve backslashes; in Windows PowerShell 5.1, single-quoted args strip inner `"` before reaching native executables, so pass tokens as separate arguments or escape `\"`.
- **`drift-watch`:** runs live without a `--provider` flag (preview-gated via `KEEPER_MANIFEST_PREVIEW=drift-watch`).

When `KEEPER_CONFIG` (and `KEEPER_COMMANDER_CONFIG`) are unset, Keeper Manifest autodiscovers `~/.keeper/config.json`. Set `KEEPER_CONFIG` explicitly when your config lives elsewhere; surrounding whitespace and one matching pair of outer quotes are stripped automatically:

```bash
# POSIX (bash / zsh)
export KEEPER_CONFIG="/abs/path/to/config.json"
```

```bat
:: Windows cmd.exe
set "KEEPER_CONFIG=D:\path\to\config.json"
```

```powershell
# Windows PowerShell
$env:KEEPER_CONFIG = "D:\path\to\config.json"
```

If a configured `KEEPER_CONFIG` path does not exist and Commander exits non-zero with a login prompt, passthrough commands append a missing-config-path hint to `stderr`.

### Core lifecycle

| Command    | What it does                                                                               | Exit codes                                              |
| ---------- | ------------------------------------------------------------------------------------------ | ------------------------------------------------------- |
| `validate` | Schema, cross-reference, and offline business-rule checks. Add `--online` for live checks. | `0` ok / `2` schema / `3` unresolved ref / `4` conflict |
| `plan`     | Compute the delta between your manifest and the live tenant. With `--out PATH`, writes a `0600` `PreparedPlan` JSON artifact and prints `plan_sha256` (computed over the saved JSON file bytes, not stdout text). | `0` no changes / `2` changes / `4` conflict             |
| `apply`    | Execute the plan. Idempotent. Writes ownership markers. Non-mock `--auto-approve` requires `--plan <file> --expected-plan-sha256 <64-hex>` (the saved-artifact `plan_sha256` from `plan --out`). `--dry-run` exits `2` when changes are pending (`0` clean, `4` conflict). Deleting 100% of owned resources (e.g. empty manifest + `--allow-delete`) requires `--allow-empty-delete` or an explicit `--max-deletes <N>`. Terraform execution requires `--allow-terraform-execution`. | `0` ok / `2` dry-run changes / `4` conflict / `5` provider error |
| `diff`     | Field-level side-by-side diff with redaction.                                              | `0` / `2`                                               |
| `pull`     | Read manifests stored as Keeper vault records back to disk (`--provider {mock,commander}`, `--no-write`, `--json`, `--allow-plaintext-credentials`). | `0` ok / `5` provider error                             |

### Adopt an existing tenant

See [Adopt an Existing Tenant](../operations/adopt-existing-tenant.md).

| Command    | What it does                                                                                                                          |
| ---------- | ------------------------------------------------------------------------------------------------------------------------------------- |
| `export`   | With `--tenant`, writes read-only manifests for the whole live tenant without secret values (**Python-only in this release**). With a file, reverse-engineers a Commander PAM JSON into a manifest (`generate: true`; `--split-sealed` for a one-time seed). |
| `discover` | Find unmanaged live PAM resources and emit manifest stubs. Runs offline and skips managed UIDs.                                       |
| `import`   | Record ownership of existing live objects matching a manifest (or folder of manifests) across vault, PAM, sharing, KSM, enterprise, and MSP (**ownership-only; Python-only in this release**). Supports `--dry-run` and `--auto-approve`. |
| `adopt`    | Ingest an external tenant-migration tool run directory. Distinct from `import`.                                                       |
| `snapshot` | Capture current live state as a point-in-time snapshot.                                                                               |

### Ongoing operations

| Command       | What it does                                                                              | Guide                                                          |
| ------------- | ----------------------------------------------------------------------------------------- | -------------------------------------------------------------- |
| `drift-watch` | Detect drift and open a PR, post to Slack, or file ServiceNow. Preview-gated.             | [Drift Watch](../operations/drift-watch.md)               |
| `orient`      | Print a one-screen orientation for new operators.                                         | [Orient](../operations/orient.md)                         |
| `doctor`      | Check Python, `keepercommander`, version, and environment.                                | - |
| `report`      | Run read-only Commander reports for passwords, compliance, security audit, and KSM usage. | [Reports](../operations/reports.md)                       |
| `bundle`      | Render a `compliance-bundle.v1` into an evidence directory.                               | [Compliance Bundles](../operations/compliance-bundles.md) |
| `audit`       | Explain the hash-chained apply or migration audit log, and run `audit nhi` for NHI counts/tier compliance (pass `--provider commander` for live tenants; default `mock` queries an empty in-memory tenant and returns 0 NHIs, emitting a stderr note in table mode). | [Audit & Verify](../operations/audit-and-verify.md)       |
| `verify`      | Verify a migration run directory's integrity. Read-only.                                  | [Audit & Verify](../operations/audit-and-verify.md)       |
| `history`     | Show change history.                                                                      | - |

### Secret lifecycle and hygiene

| Command             | What it does                                                                                                                                 |
| ------------------- | -------------------------------------------------------------------------------------------------------------------------------------------- |
| `migrate`           | Find hardcoded secrets in code, move them into KSM, and rewrite files. Includes `scan`, `plan`, `apply` (non-dry-run requires `--expected-plan-sha256 <64-hex>`), `inject-sdk`, and `from-*` bridges. |
| `ksm-ref`           | Scan for and inject `ksm://` references.                                                                                                     |
| `scan`              | Surface unmanaged or drifted identities.                                                                                                     |
| `pre-commit`        | Install a git hook that blocks hardcoded secrets.                                                                                            |
| `staleness-report`  | Report stale credentials.                                                                                                                    |
| `orphan-detect`     | Find records that drifted out of management.                                                                                                 |
| `audit-refs`        | Audit reference usage.                                                                                                                       |
| `rotation-coverage` | Report rotation coverage.                                                                                                                    |

### Integrations

| Command                       | What it does                                                                                       | Guide                                                             |
| ----------------------------- | -------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------- |
| `run`                         | Inject scoped `ksm://` or `ai-token.v1` credentials into a child process. Fail-closed and audited. | [Agent Broker (`run`)](../integrations/agent-broker-run.md)          |
| `mcp serve`                   | Start the MCP stdio server with read and plan tools. No `apply`.                                   | [AI Assistant Integration](../use-cases/ai-assistant-mcp.md) |
| `generate-workflow`           | Emit CI workflow snippets.                                                                         | [Platform / DevOps](../use-cases/platform-devops-cicd.md)             |
| `generate-compose`            | Emit Docker Compose secret wiring.                                                                 | - |
| `generate-k8s-externalsecret` | Emit a Kubernetes ExternalSecret.                                                                  | - |

### Advanced and operator

| Command             | What it does                                              |
| ------------------- | --------------------------------------------------------- |
| `bundle` / `report` | See Ongoing Operations.                                   |
| `spiffe-verify`     | Verify a JWT-SVID against a `spiffe-binding.v1` manifest. |
| `panic-revoke`      | Disabled (exits `1`; use `keeper pam action rotate -r <UID>` or `keeper enterprise-user --lock <email>`). |
| `refusal`           | Refusal-policy checks.                                    |
| `env`               | Environment helpers.                                      |
| `shim-info`         | Show shim, Commander pin, and build metadata.             |
| `live-smoke`        | Live tenant proof loop for development.                   |
| `bootstrap-ksm`     | Provision a KSM application, admin-record share, client token, and config (`--app-name`, `--config-out`, `--create-admin-record`, `--first-access-minutes`). |
| `rehearse-report`   | Consume a legacy migration rehearsal run-dir and emit a drift report (`-o/--output`, `--dry-run`, `--format {text,junit}`). Preview. |
| `state`             | Inspect and reconcile local apply-journal state files (`state status`, `state reconcile`). |
| `ci-check`          | CI convenience wrapper.                                   |
| `keeper-run`        | Thin Commander pass-through. Legacy convenience.          |

### Exit codes

| Code | Meaning |
| ---- | ------- |
| 0 | Success or clean plan with no changes. |
| 1 | Unexpected/internal error. |
| 2 | Schema invalid for `validate`; changes present for `plan` / `diff` / `apply --dry-run`. |
| 3 | Reference error or dependency cycle. |
| 4 | Plan conflict (including missing managed `uid_ref` found in Keeper Trash — run `trash restore <uid>` or permanently delete from Trash before recreating — and duplicate ownership markers). |
| 5 | Provider/capability error (including conflicting `KEEPER_PASSWORD` vs Commander config password, untrusted `KEEPER_BIN`, or 100% deletion without `--allow-empty-delete` / `--max-deletes`). |

> **Windows PowerShell 5.1:** Check `$LASTEXITCODE` for exit code `2` (changes or drift detected), since `powershell.exe -Command` converts non-zero native exit codes into exit `1`.

### Lifecycle and isolation safeguards

- **Trash conflict:** When a missing managed `uid_ref` is discovered in Keeper Trash (best-effort `trash list --format json`), planning emits `CONFLICT` (exit `4`) with a `trash restore <uid>` hint instead of silently recreating a duplicate record with a new UID.
- **Unnamed manifest isolation:** `keeper-vault.v1` and `keeper-vault-sharing.v1` no longer fall back to shared `"vault"` / `"vault-sharing"` ownership names; CLI planning derives the file stem and direct diff calls require an explicit `manifest_name` (or manifest `name:`).
- **Mass-delete guard:** Deleting 100% of owned resources (empty manifest + `--allow-delete`) fails closed with exit `5` unless `--allow-empty-delete` or an explicit `--max-deletes <N>` is passed.
- **Auth env conflict:** `EnvLoginHelper` fails closed (exit `5`) when `KEEPER_PASSWORD` conflicts with a plaintext password stored in the Commander config, matching `KsmLoginHelper`.
- **Saved-plan digest (`plan_sha256`):** `plan --out <file>` writes a canonical `0600` JSON file and prints its `plan_sha256` (in `--json` mode as the `plan_sha256` field alongside `plan_out`). Always pass that saved-artifact digest (not a hash of stdout text) to `apply --plan <file> --expected-plan-sha256 <64-hex>`.

`mock` is the default provider.

Live writes require `--provider commander` or the narrower `service` record lane.
Service mode requires an explicit `--folder-uid` (or `KEEPER_DECLARATIVE_FOLDER`)
and verifies supported record changes by readback. Use `commander` for credential
writes, PAM configurations/gateways, relationships and advanced settings; see
[Service Mode limits](../capabilities/COMMANDER_SERVICE_MODE.md).

See [Provider Modes](../concepts/provider-modes.md).
