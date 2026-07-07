---
title: CLI reference
description: Complete Keeper Manifest command reference (aligned with docs.keeper.io).
---

# All Commands

## Command reference — the complete verb list

Every Keeper Manifest command, grouped by what you're trying to do.

Run any command with `--help` for its full options.

Global flags: `--provider {mock,commander,service}` or `KEEPER_MANIFEST_PROVIDER`.

### Core lifecycle

| Command    | What it does                                                                               | Exit codes                                              |
| ---------- | ------------------------------------------------------------------------------------------ | ------------------------------------------------------- |
| `validate` | Schema, cross-reference, and offline business-rule checks. Add `--online` for live checks. | `0` ok / `2` schema / `3` unresolved ref / `4` conflict |
| `plan`     | Compute the delta between your manifest and the live tenant.                               | `0` no changes / `2` changes / `4` conflict             |
| `apply`    | Execute the plan. Idempotent. Writes ownership markers.                                    | `0` ok / `5` provider error                             |
| `diff`     | Field-level side-by-side diff with redaction.                                              | `0` / `2`                                               |

### Adopt an existing tenant

See [Adopt an Existing Tenant](../operations/adopt-existing-tenant.md.md).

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
| `drift-watch` | Detect drift and open a PR, post to Slack, or file ServiceNow. Preview-gated.             | [Drift Watch](../operations/drift-watch.md.md)               |
| `orient`      | Print a one-screen orientation for new operators.                                         | [Orient](../operations/orient.md.md)                         |
| `doctor`      | Check Python, `keepercommander`, version, and environment.                                | —                                                              |
| `report`      | Run read-only Commander reports for passwords, compliance, security audit, and KSM usage. | [Reports](../operations/reports.md.md)                       |
| `bundle`      | Render a `compliance-bundle.v1` into an evidence directory.                               | [Compliance Bundles](../operations/compliance-bundles.md.md) |
| `audit`       | Explain the hash-chained apply or migration audit log.                                    | [Audit & Verify](../operations/audit-and-verify.md.md)       |
| `verify`      | Verify a migration run directory's integrity. Read-only.                                  | [Audit & Verify](../operations/audit-and-verify.md.md)       |
| `history`     | Show change history.                                                                      | —                                                              |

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
| `mcp serve`                   | Start the MCP stdio server with read and plan tools. No `apply`.                                   | [AI Assistant Integration](../use-cases/ai-assistant-integration.md) |
| `webui`                       | Launch the browser UI. Loopback by default.                                                        | [Web UI](../integrations/web-ui.md)                                  |
| `generate-workflow`           | Emit CI workflow snippets.                                                                         | [Platform / DevOps](../use-cases/platform-devops.md)                 |
| `generate-compose`            | Emit Docker Compose secret wiring.                                                                 | —                                                                 |
| `generate-k8s-externalsecret` | Emit a Kubernetes ExternalSecret.                                                                  | —                                                                 |

### Advanced and operator

| Command             | What it does                                              |
| ------------------- | --------------------------------------------------------- |
| `bundle` / `report` | See Ongoing Operations.                                   |
| `spiffe-verify`     | Verify a JWT-SVID against a `spiffe-binding.v1` manifest. |
| `panic-revoke`      | Emergency credential revocation.                          |
| `refusal`           | Refusal-policy checks.                                    |
| `env`               | Environment helpers.                                      |
| `shim-info`         | Show shim, Commander pin, and build metadata.             |
| `live-smoke`        | Live tenant proof loop for development.                   |
| `ci-check`          | CI convenience wrapper.                                   |
| `keeper-run`        | Thin Commander pass-through. Legacy convenience.          |

### Exit codes

| Code | Meaning                                                                  |
| ---- | ------------------------------------------------------------------------ |
| `0`  | Success or clean plan with no changes.                                   |
| `1`  | Unexpected error.                                                        |
| `2`  | Invalid schema for `validate`, or changes present for `plan` and `diff`. |
| `3`  | Unresolved `uid_ref` or dependency cycle.                                |
| `4`  | Plan has conflicts.                                                      |
| `5`  | Provider or capability error.                                            |

`mock` is the default provider.

Live writes require `--provider commander` or `service`.

See [Provider Modes](../concepts/provider-modes.md).
