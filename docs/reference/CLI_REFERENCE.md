# CLI reference

This page lists the visible top-level `keeper-manifest` commands. Run
`keeper-manifest <command> --help` for command-specific flags and examples.

For deeper references, see [`MIGRATE.md`](./MIGRATE.md) for `migrate` and
`ksm-ref`, [`VALIDATION_STAGES.md`](./VALIDATION_STAGES.md) for validation
exit semantics, and [`EXAMPLES.md`](./EXAMPLES.md) for manifest examples.

Provider choices at the CLI are `mock`, `commander`, and `service`. Custom
operator aliases belong to the WebUI provider config, not the public CLI.

---

## Core lifecycle

| Command | What it does | Notes |
|---|---|---|
| `validate PATH` | Validate JSON Schema and cross-references for a manifest. | Exit 0 clean, 2 schema/business-rule invalid, 3 unresolved reference. |
| `plan PATH` | Compute an execution plan against the selected provider. | Exit 0 no changes, 2 changes present, 4 conflict, 5 provider error. |
| `diff PATH` | Show field-level plan differences with redaction. | Same clean/changes/conflict shape as `plan`. |
| `apply PATH` | Apply a manifest through the selected provider. | Mutating verb. Use `--provider commander` for live Keeper writes. |
| `import PATH` | Adopt unmanaged live records that match import selectors. | Mutating verb. Review the generated plan before applying. |
| `export PATH` | Lift Commander-shaped PAM project JSON into a manifest shape. | Useful when moving from existing Commander project data. |
| `discover` | List unmanaged PAM resources with no Keeper Manifest ownership marker. | Read-only. |
| `pull` | Read `keeper-manifest-spec.v1` manifests stored as Keeper vault records back to disk. | Read-only unless writing local files. |

## Adoption and migration

| Command | What it does |
|---|---|
| `adopt PATH` | Adopt legacy migrated records under Keeper Manifest ownership. |
| `migrate` | Migrate hardcoded secrets to KSM with scan, plan, apply, and SDK injection flows. |
| `ksm-ref` | List, inspect, scan, and inject KSM reference strings without printing secret values. |
| `scan` | Surface unmanaged identities and candidate manifest resources. |

## Authoring and CI

| Command | What it does |
|---|---|
| `pre-commit` | Install or run the git pre-commit secret intercept. |
| `ci-check PATH` | Run a plan and exit 2 when drift is detected. |
| `generate-workflow` | Generate a CI workflow file for Keeper Manifest checks. |
| `generate-compose` | Generate Docker Compose support for local Keeper Manifest flows. |
| `generate-k8s-externalsecret` | Generate an ExternalSecret CRD mapping for the Keeper ESO provider. |
| `refusal PATH` | Run refusal-policy checks on a manifest. |

## Secret lifecycle

| Command | What it does |
|---|---|
| `env PATH` | Print KSM-backed environment mappings for a manifest without resolving secret values. |
| `audit-refs PATH` | Scan a codebase for KSM refs and validate the references. |
| `orphan-detect` | Find live Keeper resources absent from committed manifests. |
| `rotation-coverage` | Report PAM resources with and without rotation coverage. |
| `staleness-report` | Report resources whose latest rotation is older than policy. |
| `panic-revoke UID_REF [UID_REF...]` | Mark matched resources for emergency revocation follow-up. |

## Reporting and evidence

| Command | What it does |
|---|---|
| `report KIND` | Run read-only Commander reports and print JSON-friendly output. |
| `history` | Show keeper-manifest activity from the local audit log. |
| `audit` | Inspect audit log records and forensics details. |
| `verify PATH` | Verify legacy migration run-directory integrity. |
| `snapshot` | Generate a compliance evidence snapshot, including SPDX or CycloneDX output. |
| `bundle PATH` | Generate a compliance evidence bundle from a `compliance-bundle.v1` manifest. |

## Runtimes and integrations

| Command | What it does |
|---|---|
| `webui` | Launch the browser-based Keeper Manifest dashboard. |
| `mcp` | Run the Keeper Manifest MCP server or list MCP tools. |
| `run` | Resolve an `ai-token.v1` identity, inject scoped environment, audit, and exec a child command. |
| `drift-watch` | Run the autonomous PAM drift detection loop. |
| `keeper-run` | Run an arbitrary Commander command through the Keeper Manifest launcher. |
| `live-smoke` | Run the opt-in live tenant smoke loop and write sanitized output. |
| `spiffe-verify` | Verify a JWT-SVID against a `spiffe-binding.v1` manifest. |

## Diagnostics and bootstrap

| Command | What it does |
|---|---|
| `doctor` | Check Python, `keepercommander`, package version, and safe environment hints. |
| `orient` | Print a short orientation for agents and operators. |
| `shim-info` | Emit the Keeper Manifest shim descriptor and Commander compatibility info. |
| `bootstrap-ksm` | Provision a KSM application and admin credential record for automation. |

---

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | Success or clean plan. |
| 1 | Unexpected/internal error. |
| 2 | Schema invalid for `validate`; changes present for `plan` / `diff`. |
| 3 | Reference error or dependency cycle. |
| 4 | Plan conflict. |
| 5 | Provider/capability error. |
| 130 | Interrupted by SIGINT. |

`validate` treats exit 2 as failure. `plan` and `diff` use exit 2 as an
informational "changes present" signal, so CI must branch on the command as
well as the integer code.

---

## Global flags

| Flag | Default | Meaning |
|---|---|---|
| `--provider [mock|commander|service]` | `mock` | Provider implementation. `mock` is offline, `commander` uses Keeper Commander locally, and `service` calls a remote service. |
| `--folder-uid TEXT` | none | Keeper shared-folder UID scope for the Commander provider. |
| `--ksm-creds-record-uid TEXT` | none | Load Commander admin credentials from a KSM record for headless CI or agent runs. |
| `--version` | none | Print the installed version and exit. |
| `-h, --help` | none | Print command-specific help and exit. |

Many commands also support command-local flags such as `--json`, `--output`,
`--dry-run`, or `--auto-approve`. Run `keeper-manifest <command> --help` for
the exact contract before scripting a command.

---

## Related references

- [`MIGRATE.md`](./MIGRATE.md) - full `migrate` and `ksm-ref` command reference.
- [`VALIDATION_STAGES.md`](./VALIDATION_STAGES.md) - per-family validation pipeline.
- [`EXAMPLES.md`](./EXAMPLES.md) - example manifest index, grouped by goal.
- [`LIBRARY_API.md`](./LIBRARY_API.md) - Python library API surfaces.
- [`docs/api/stability.md`](../api/stability.md) - JSON envelope stability tiers.
