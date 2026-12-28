---
title: CLI reference
description: Complete Keeper Manifest command reference (aligned with docs.keeper.io).
---

# All Commands

## Command reference - the complete verb list

Every Keeper Manifest command, grouped by what you're trying to do.

Run any command with `--help` for its full options.

Global flags: `--provider {mock,commander,service}` or `KEEPER_MANIFEST_PROVIDER`.

### Core lifecycle

| Command    | What it does                                                                               | Exit codes                                              |
| ---------- | ------------------------------------------------------------------------------------------ | ------------------------------------------------------- |
| `validate` | Schema, cross-reference, and offline business-rule checks. Add `--online` for live checks. | `0` ok / `2` schema / `3` unresolved ref / `4` conflict |
| `plan`     | Compute the delta between your manifest and the live tenant. Add `--out <path>` to save a canonical pre-credential plan artifact with `plan_sha256` (zero secret bytes; accepted field aliases canonicalized before hashing). Supports `--max-deletes <N>` and `--allow-empty-delete` blast-radius guards. Live `keeper-vault.v1` planning checks Keeper Trash and fails closed (`exit 4`) with a `trash restore <uid>` hint when a managed record is in Trash or when Trash cannot be observed before a planned `CREATE`. | `0` no changes / `2` changes / `4` conflict             |
| `apply`    | Execute the plan. Idempotent. Writes ownership markers. Live `--auto-approve` (non-mock, non-`--dry-run`) requires `--plan <path> --expected-plan-sha256 <64-hex>` (breaking change). Preflight verifies the saved plan against the canonicalized pre-credential document before resolving KSM secrets and binds `password_ksm_ref` identity without writing secret bytes to saved plans or logs. Supports `--max-deletes <N>` and `--allow-empty-delete`. | `0` ok / `4` conflict / `5` provider error                             |
| `diff`     | Field-level side-by-side diff with redaction. Supports `--max-deletes <N>` and `--allow-empty-delete`. | `0` / `2` / `4`                                               |

### Adopt an existing tenant

See [Adopt an Existing Tenant](../operations/adopt-existing-tenant.md).

| Command    | What it does                                                                                                                          |
| ---------- | ------------------------------------------------------------------------------------------------------------------------------------- |
| `export`   | Reverse-engineer a Commander PAM JSON into a manifest. Credentials become `generate: true`. Use `--split-sealed` for a one-time seed. |
| `discover` | Find unmanaged live PAM resources and emit manifest stubs. Runs offline and skips managed UIDs.                                       |
| `import`   | Adopt unmanaged live records matching the manifest and write ownership markers. Supports `--dry-run` and `--auto-approve`.            |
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
| `audit`       | Explain the hash-chained apply or migration audit log.                                    | [Audit & Verify](../operations/audit-and-verify.md)       |
| `verify`      | Verify a migration run directory's integrity. Read-only.                                  | [Audit & Verify](../operations/audit-and-verify.md)       |
| `history`     | Show change history.                                                                      | - |

### Secret lifecycle and hygiene

| Command             | What it does                                                                                                                                 |
| ------------------- | -------------------------------------------------------------------------------------------------------------------------------------------- |
| `migrate`           | Find hardcoded secrets in code, move them into KSM, and rewrite files. Includes `scan`, `plan`, `apply`, `inject-sdk`, and `from-*` bridges. |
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
| `panic-revoke`      | Annotate manifest with `# PANIC-REVOKE` comment (preserving strict schema validation) and emit a redacted revoke proposal JSON. |
| `refusal`           | Refusal-policy checks.                                    |
| `env`               | Environment helpers.                                      |
| `shim-info`         | Show shim, Commander pin, and build metadata.             |
| `live-smoke`        | Live tenant proof loop for development.                   |
| `ci-check`          | CI convenience wrapper (`--strict` turns warnings/skips into exit `2`). Exit codes: `0` clean / `2` drift or `--strict` warning / `4` conflict. |
| `keeper-run`        | Thin Commander pass-through. Legacy convenience.          |

### Exit codes

| Code | Meaning |
| ---- | ------- |
| 0 | Success or clean plan with no changes. |
| 1 | Unexpected/internal error. |
| 2 | Schema invalid for `validate`; changes present for `plan` / `diff`. |
| 3 | Reference error or dependency cycle. |
| 4 | Plan conflict. |
| 5 | Provider/capability error. |

`mock` is the default provider.

Live writes require `--provider kpr` (or `commander` alias). Conflicting `KEEPER_*` auth environment variables fail closed at connect time; set `KEEPER_MANIFEST_ALLOW_CONFIG_AUTODISCOVERY=0` to disable implicit `~/.config/keeper/ksm-config.json` and `~/.keeper/ksm-config.json` probing.

Delete safety guards: `--max-deletes <N>` fails closed (`exit 4`) when planned deletes exceed `N`. An empty manifest with `--allow-delete` refuses to delete 100% of owned resources unless `--allow-empty-delete` is passed (`exit 4`).

See [Provider Modes](../concepts/provider-modes.md).
