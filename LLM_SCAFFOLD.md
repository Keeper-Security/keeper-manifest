# LLM Scaffold

Keeper Manifest is a declarative tool for Keeper tenant state. Agents should use this file to find the right package, command, doc, or test area before editing.

## Current Verification

Latest reconciliation ran on 2026-06-03. The packaged registry exposes **55** manifest
families: 20 Commander-backed, 15 partial Commander apply, 2 REST/env, 2
external CLI shims, and 16 upstream-gap rows. Current test smoke:
`4,144 passed, 49 skipped, 1 xfailed`. Coverage excluding live/integration/perf:
**82%**.

## Read First

| Need | Read |
|---|---|
| Product summary and quick start | [`README.md`](./README.md) |
| Agent operating contract | [`AGENTS.md`](./AGENTS.md) |
| Repository map (top-level) | [`SCAFFOLD.md`](./SCAFFOLD.md) |
| Per-directory scaffolds (deep map) | every directory carries a local `SCAFFOLD.md`; start at [`SCAFFOLD.md`](./SCAFFOLD.md) and follow the subdirectory tables. |
| Manifest-family support status | [`docs/KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](./docs/capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md) |
| Row-by-row capability reasoning | [`./docs/capabilities/CAPABILITY_STATUS.md`](./docs/capabilities/CAPABILITY_STATUS.md) |
| Upstream Commander surface snapshot | [`docs/CAPABILITY_MATRIX.md`](./docs/capabilities/CAPABILITY_MATRIX.md) |
| Validation and exit codes | [`docs/VALIDATION_STAGES.md`](./docs/reference/VALIDATION_STAGES.md) |
| Live tenant testing | [`docs/LIVE_TEST_RUNBOOK.md`](./docs/operations/LIVE_TEST_RUNBOOK.md) |
| Design intent vs shipped reality | [`docs/architecture/intent-vs-reality.md`](./docs/architecture/intent-vs-reality.md) |
| Manifests-in-vault family brief | [`docs/families/keeper-manifest-spec.v1.md`](./docs/families/keeper-manifest-spec.v1.md) |
| Credential handling model (3 tiers) | [`docs/security/credential-handling.md`](./docs/security/credential-handling.md) |
| Migrating a legacy codebase to KSM | [`docs/start/MIGRATION.md`](./docs/start/MIGRATION.md) |
| `migrate` CLI reference | [`docs/reference/MIGRATE.md`](./docs/reference/MIGRATE.md) |
| Where Craig should start review | [`.internal/environments/PERSONA-ENVS-CAPSTONE.md`](./.internal/environments/PERSONA-ENVS-CAPSTONE.md) |

## Package Map

```text
keeper_manifest/
├── auth/          # login helpers and helper protocol
├── cli/           # Click commands and renderers (incl. cmd_ksm_ref, cmd_migrate)
├── core/          # schemas, models, diff, planner, metadata, validation
│                  # (incl. credential_refs.py + sealed.py for Tier-2)
├── crossplane/    # Crossplane helper boundary
├── integrations/  # Slack, tickets, K8s/ESO, scanners, CSPM, LangChain
├── migrate/       # automated codebase migration to KSM (scan/plan/apply/inject-sdk)
├── policy/        # policy-engine slot
├── providers/     # mock, Commander, and service providers
├── secrets/       # KSM bootstrap and message-bus helpers
├── security/      # redaction and bounded IO
└── shim/          # stable shim for Keeper migration tooling
```

## Command Model

Keeper Manifest follows the same lifecycle everywhere:

```text
validate -> plan -> apply
           |       |
           |       +-> writes ownership markers through a provider
           +-> diff, import, export, report, audit, verify
```

Exit-code expectations are stable:

| Code | Meaning |
|---|---|
| `0` | Success or clean plan. |
| `1` | Unexpected error or policy failure where documented. |
| `2` | Validation failure, diff present, or plan changes pending. |
| `3` | Unresolved reference or dependency cycle. |
| `4` | Conflict row requiring operator decision. |
| `5` | Provider or capability failure with `next_action`. |

## Sibling Distributions

| Distribution | Path | Launcher |
|---|---|---|
| MCP server | [`keeper-manifest-mcp-server/`](./keeper-manifest-mcp-server/) | `keeper-manifest mcp serve` or `keeper-manifest-mcp-server` |
| WebUI | [`keeper-manifest-webui/`](./keeper-manifest-webui/) | `keeper-manifest webui` or `keeper-manifest-webui` |
| Drift watch | [`keeper-manifest-drift-watch/`](./keeper-manifest-drift-watch/) | `keeper-manifest drift-watch` |

## Integration Areas

| Area | Path | Purpose |
|---|---|---|
| Crossplane | [`crossplane/`](./crossplane/) | XRD and Composition stubs. |
| Kubernetes | [`kubernetes/`](./kubernetes/) | Operator, ESO, Flux, and Argo CD assets. |
| Pulumi | [`pulumi/`](./pulumi/) | Dynamic provider skeleton. |
| Terraform | [`terraform/`](./terraform/) | Module and bridge examples. |
| GitHub Actions | [`.github/actions/keeper-manifest/`](./.github/actions/keeper-manifest/) | Composite action wrapper. |

## Where To Land Changes

| Change | Primary files |
|---|---|
| New schema family | `keeper_manifest/core/schemas/`, model module, loader registry, examples, tests. |
| New CLI command | `keeper_manifest/cli/`, `AGENTS.md`, command docs, tests. |
| Provider capability | `keeper_manifest/providers/`, mock provider, capability docs, tests. |
| Security behavior | `keeper_manifest/security/`, threat model, regression tests. |
| WebUI behavior | `keeper-manifest-webui/`, but do not change generated static assets unless the task explicitly scopes them. |
| MCP tool | `keeper-manifest-mcp-server/`, MCP docs, tool tests. |
| Documentation-only change | Relevant `docs/` file plus `docs/SCAFFOLD.md` when the inventory changes. |

## Guardrails

- Do not edit live Keeper state and manifests in the same change without a plan showing the drift.
- Do not retry `apply` after exit `5` until `next_action` is read.
- Do not remove ownership markers manually.
- Do not claim support for a manifest family beyond its status in [`docs/KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](./docs/capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md).
- Do not commit secrets, local credentials, or live tenant evidence.
- Keep public docs focused on current behavior, commands, support status, and operator decisions.

## Preserved External Names

These strings are allowed because they are external Keeper Migration Tool contracts or signed fixture bytes:

- `keeper_tenant_migrate.integrations.dsk_hooks`

  *This is an upstream `keeper_tenant_migrate` wire identifier, not a Keeper Manifest symbol; the legacy `dsk` substring stays fixed in integration paths.*

- `dsk_adoptable`

  *This is an upstream migration/fixture column name from `keeper_tenant_migrate`; keep the `dsk` prefix for wire compatibility.*

- `dsk-minisign-rehearsal`

  *This is upstream signed fixture / rehearsal bytes in tests; the `dsk` token is part of the stable wire identifier, not local product naming.*

Treat any other unexpected legacy identifier as a cleanup candidate.
