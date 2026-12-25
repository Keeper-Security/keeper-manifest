---
title: CLI reference
description: Complete Keeper Manifest command reference (aligned with docs.keeper.io).
---

# All Commands

## Command reference - the complete verb list

Every Keeper Manifest command, grouped by what you're trying to do.

Run any command with `--help` for its full options.

Global flags go **before** the command: `keeper-manifest --provider commander diff env.yaml`. The main ones are `--provider {mock,commander,service}` (or `KEEPER_MANIFEST_PROVIDER`) and `--folder-uid`. `plan`, `apply`, `pull`, `discover`, and `ci-check` also accept `--provider` after the command.

### Core lifecycle

| Command    | What it does                                                                               | Exit codes                                              |
| ---------- | ------------------------------------------------------------------------------------------ | ------------------------------------------------------- |
| `validate` | Schema, cross-reference, and offline business-rule checks. Add `--online` for live checks. | `0` ok / `2` schema / `3` unresolved ref / `5` tenant check failed |
| `plan`     | Compute the delta between your manifest and the live tenant.                               | `0` no changes / `2` changes / `4` conflict             |
| `apply`    | Execute the plan. Idempotent. Writes ownership markers.                                    | `0` ok / `2` changes, with `--dry-run` / `4` conflict / `5` provider error |
| `diff`     | Field-level side-by-side diff with redaction.                                              | `0` / `2`                                               |

### Adopt an existing tenant

See [Adopt an Existing Tenant](../operations/adopt-existing-tenant.md).

| Command    | What it does                                                                                                                          |
| ---------- | ------------------------------------------------------------------------------------------------------------------------------------- |
| `export`   | With `--tenant -o FOLDER`, write the live tenant as manifests. Narrow it with `--family`, and add notes with `--include-notes`. With a Commander PAM project file, convert that file instead. |
| `discover` | List unmanaged resources in a Commander PAM project file and write starter manifests. Runs offline.                                       |
| `import`   | Record ownership of existing objects that match a manifest, or every manifest in a folder. Changes nothing else. `0` ok / `4` conflict / `5` provider error. |
| `adopt`    | Ingest an external tenant-migration tool run directory. Distinct from `import`.                                                       |
| `snapshot` | Generate a compliance evidence snapshot across PAM resource types (JSON, YAML, SARIF, SPDX, or CycloneDX).                            |
| `pull`     | Write manifests stored as Keeper vault records back to disk.                                                                          |
| `bootstrap-ksm` | Create the first KSM application and client config for automation.                                                               |
| `rehearse-report` | Summarize a migration rehearsal run directory.                                                                                 |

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
| `history`     | Show Keeper Manifest activity from the Commander audit log.                               | - |
| `state`       | Inspect or reconcile the local apply journal after an interrupted apply.                  | [File Locking](../operations/file-locking.md) |

### Secret lifecycle and hygiene

| Command             | What it does                                                                                                                                 |
| ------------------- | -------------------------------------------------------------------------------------------------------------------------------------------- |
| `migrate`           | Find hardcoded secrets in code, move them into KSM, and rewrite files. Includes `scan`, `plan`, `apply`, `inject-sdk`, and `from-*` bridges. |
| `ksm-ref`           | Scan for and inject `ksm://` references.                                                                                                     |
| `scan`              | Surface unmanaged or drifted identities (`scan nhi-drift`).                                                                                                     |
| `pre-commit`        | Install a git hook that blocks hardcoded secrets.                                                                                            |
| `staleness-report`  | Report stale credentials.                                                                                                                    |
| `orphan-detect`     | Find live resources that no local manifest references.                                                                                                 |
| `audit-refs`        | Scan a codebase for KSM references and check them.                                                                                                                       |
| `rotation-coverage` | Report rotation coverage.                                                                                                                    |

### Integrations

| Command                       | What it does                                                                                       | Guide                                                             |
| ----------------------------- | -------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------- |
| `run`                         | Run a command under an `ai-token.v1` identity. Preview: stops unless you opt into unscoped passthrough. | [Agent Broker (`run`)](../integrations/agent-broker-run.md)          |
| `mcp serve`                   | Start the MCP server. Same as running `keeper-manifest-mcp-server`. Needs version 1.2.0 or later.        | [AI Assistant Integration](../use-cases/ai-assistant-mcp.md) |
| `generate-workflow`           | Emit CI workflow snippets.                                                                         | [Platform / DevOps](../use-cases/platform-devops-cicd.md)             |
| `generate-compose`            | Emit Docker Compose secret wiring.                                                                 | - |
| `generate-k8s-externalsecret` | Emit a Kubernetes ExternalSecret.                                                                  | - |

### Advanced and operator

| Command             | What it does                                              |
| ------------------- | --------------------------------------------------------- |
| `bundle` / `report` | See Ongoing Operations.                                   |
| `spiffe-verify`     | Verify a JWT-SVID against a `spiffe-binding.v1` manifest. |
| `panic-revoke`      | Mark a resource for emergency revocation. It annotates the manifest; it does not revoke anything by itself. |
| `refusal`           | Refusal-policy checks.                                    |
| `env`               | Print the environment mappings a manifest defines.        |
| `shim-info`         | Show shim, Commander pin, and build metadata.             |
| `live-smoke`        | Live tenant proof loop for development.                   |
| `ci-check`          | Run a plan and exit `2` on drift. Uses `commander` unless you pass `--provider mock`. |
| `keeper-run`        | Run one Commander command through the configured session. |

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

Live writes require `--provider commander` or the narrower `service` record lane.
Service mode requires an explicit `--folder-uid` (or `KEEPER_DECLARATIVE_FOLDER`)
and verifies supported record changes by readback. Use `commander` for credential
writes, PAM configurations/gateways, relationships and advanced settings; see
[Service Mode limits](../capabilities/COMMANDER_SERVICE_MODE.md).

See [Provider Modes](../concepts/provider-modes.md).
